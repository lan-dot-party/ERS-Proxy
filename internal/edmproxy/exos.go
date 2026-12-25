package edmproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/lan-dot-party/ers-proxy/internal/devices"
	"github.com/lan-dot-party/ers-proxy/internal/store"
	"github.com/lan-dot-party/ers-proxy/internal/upstream"
)

// Chalet, the web interface of EXOS, is an AngularJS application. It logs in
// with a SOAP request (/xmlservice/) and keeps the session ID, the user name
// and the password in sessionStorage. With the password it also logs in to the
// file API (/app/login, a JSON body; after that HTTP Basic). With an automatic
// login the proxy opens the SOAP session itself and gives the page everything
// but the password: that field stays empty, and the proxy fills in the stored
// login when the page uses it (chaletAuth, chaletAppLogin).

// pageAuthHeader carries an Authorization header set by the page's script from
// the shim to the proxy. The real Authorization header of a browser request is
// never forwarded: it could belong to a reverse proxy in front of the portal.
const pageAuthHeader = "X-Ersproxy-Authorization"

// Page storage keys of Chalet.
const (
	chaletAddrKey    = "l:ipAddr" // address Chalet sends its requests to
	chaletUserKey    = "s:login"
	chaletPassKey    = "s:loginPass"
	chaletSessionKey = "s:soapSessionId"
	chaletRightKey   = "s:accessRight"
)

// chaletAppLogin is where Chalet logs in to its file API.
const chaletAppLogin = "/app/login"

// maxSOAPReply bounds the answer to the login request.
const maxSOAPReply = 256 << 10

// urlHostname returns the host of a device URL as browsers write it.
func urlHostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return h
}

// chaletHosts returns the host names the shim maps to the device (EXOS only).
func chaletHosts(d *store.Device) []string {
	if !d.EXOS() {
		return nil
	}
	return []string{urlHostname(d.URL)}
}

// chaletLoggedIn reports whether the page storage holds a Chalet session.
func chaletLoggedIn(ps *proxySession) bool {
	return ps.storage.get(chaletUserKey) != "" && ps.storage.get(chaletSessionKey) != ""
}

// chaletAuth returns the Authorization value for a request of the page: the
// page's own, or the stored login if the page was logged in automatically
// (same user name, empty password).
func (s *proxySession) chaletAuth(page string) string {
	if s.basicAuth == "" {
		return page
	}
	user, pass, ok := basicLogin(page)
	stored, _, _ := basicLogin(s.basicAuth)
	if ok && pass == "" && user == stored {
		return s.basicAuth
	}
	return page
}

// chaletAppLogin fills the stored login into a request to /app/login of a page
// that was logged in automatically (same rule as chaletAuth).
func (s *proxySession) chaletAppLogin(r *http.Request) error {
	data, err := io.ReadAll(r.Body)
	r.Body.Close()
	if err != nil {
		return err
	}
	var login struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	user, pass, ok := basicLogin(s.basicAuth)
	if ok && json.Unmarshal(data, &login) == nil && login.Password == "" && login.Username == user {
		login.Password = pass
		data, _ = json.Marshal(login)
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	r.Header.Set("Content-Length", strconv.Itoa(len(data)))
	return nil
}

func basicLogin(v string) (user, pass string, ok bool) {
	return (&http.Request{Header: http.Header{"Authorization": {v}}}).BasicAuth()
}

// chaletLogin opens a SOAP session with the stored login and prepares the page
// storage, so that Chalet starts logged in.
func chaletLogin(ctx context.Context, ps *proxySession, c *upstream.Client, cred devices.Credentials) error {
	// EXOS does not decode entities in the password; like Chalet, send it as
	// CDATA. What cannot be written that way is left to the login page.
	if strings.ContainsAny(cred.Username, "<>&") || strings.Contains(cred.Password, "]]>") {
		return errors.New("the stored login has characters that EXOS's login request cannot carry")
	}
	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>` +
		`<ns0:openSessionRequest xmlns:ns0="http://www.extremenetworks.com/XMLSchema/xos/common"><ns0:session>` +
		`<ns0:appName>ers-proxy</ns0:appName><ns0:username>` + cred.Username + `</ns0:username>` +
		`<ns0:password><![CDATA[` + cred.Password + `]]></ns0:password>` +
		`</ns0:session></ns0:openSessionRequest></soap:Body></soap:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base().JoinPath("/xmlservice/").String(), strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/xml;charset=UTF-8")
	resp, err := c.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSOAPReply))
	if err != nil {
		return fmt.Errorf("read login answer: %w", err)
	}
	var reply struct {
		Session struct {
			ID    string `xml:"sessionId"`
			Right string `xml:"accessRight"`
		} `xml:"Body>openSessionReply>session"`
		Fault string `xml:"Body>Fault>faultstring"`
	}
	if err := xml.Unmarshal(data, &reply); err != nil {
		return fmt.Errorf("login answer (HTTP %d) is not SOAP: %w", resp.StatusCode, err)
	}
	if reply.Fault != "" {
		// Also other faults than a wrong password (e.g. too many sessions).
		return fmt.Errorf("%w (%s)", ErrLoginRejected, sanitizeHeader(reply.Fault))
	}
	if reply.Session.ID == "" {
		return fmt.Errorf("login answer (HTTP %d) has no session", resp.StatusCode)
	}
	ps.jar.store(resp)
	ps.basicAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.Username+":"+cred.Password))
	ps.storage.setKey(chaletUserKey, cred.Username)
	ps.storage.setKey(chaletPassKey, "")
	ps.storage.setKey(chaletRightKey, reply.Session.Right)
	ps.storage.setKey(chaletSessionKey, reply.Session.ID)
	ps.swapChalet(reply.Session.ID)
	return nil
}

// swapChalet records the open SOAP session and returns the one it replaces
// ("" if there was none or it is the same).
func (s *proxySession) swapChalet(id string) string {
	s.chaletMu.Lock()
	defer s.chaletMu.Unlock()
	old := s.chaletSession
	s.chaletSession = id
	if old == id {
		return ""
	}
	return old
}

// closeChalet closes the SOAP session of ps at the switch unless it is still
// the current one ("" = none). EXOS allows only a few web sessions and keeps an
// abandoned one for 15 minutes; Chalet's own logout does not close it when the
// page was loaded with a session. It does not block and is best effort.
func (p *Proxy) closeChalet(ps *proxySession, current string) {
	if !ps.device.EXOS() {
		return
	}
	id := ps.swapChalet(current)
	if id == "" {
		return
	}
	go func() {
		c, err := p.client(ps.device)
		if err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), p.app.Cfg.Proxy.RequestTimeout)
			defer cancel()
			err = chaletClose(ctx, c, id)
		}
		if err != nil {
			p.log.Debug("web session not closed at the switch", "device", ps.device.Name, "err", err)
		}
	}()
}

func chaletClose(ctx context.Context, c *upstream.Client, id string) error {
	var esc bytes.Buffer
	_ = xml.EscapeText(&esc, []byte(id))
	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header>` +
		`<ns0:hdr xmlns:ns0="http://www.extremenetworks.com/XMLSchema/xos/common"><reqId>1</reqId><sessionId>` + esc.String() +
		`</sessionId></ns0:hdr></soap:Header><soap:Body>` +
		`<ns0:closeSessionRequest xmlns:ns0="http://www.extremenetworks.com/XMLSchema/xos/common"/></soap:Body></soap:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base().JoinPath("/xmlservice/").String(), strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/xml;charset=UTF-8")
	resp, err := c.Transport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSOAPReply))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
