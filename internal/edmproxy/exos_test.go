package edmproxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lan-dot-party/ers-proxy/internal/devices"
	"github.com/lan-dot-party/ers-proxy/internal/mockswitch"
	"github.com/lan-dot-party/ers-proxy/internal/store"
)

const exosPass = `p&<w"1`

// fakeChalet is a synthetic stand-in for the web server of EXOS: the start
// page, the SOAP login and the file API with HTTP Basic.
type fakeChalet struct {
	mu     sync.Mutex
	logins int
	auth   []string // Authorization headers seen by /app/
	marker bool     // the shim's header reached the switch
	cookie string   // Cookie header of the last /app/ request
	bodies []string // bodies of /app/login
	closed []string // session IDs of closeSessionRequest
}

func (f *fakeChalet) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get(pageAuthHeader) != "" {
		f.marker = true
	}
	switch {
	case r.URL.Path == "/":
		w.Header().Set("Content-Type", "text/html;charset=utf-8")
		_, _ = io.WriteString(w, `<!DOCTYPE html><html><head><script src="js/chalet.min.js"></script></head><body></body></html>`)
	case r.URL.Path == "/xmlservice/" && r.Method == http.MethodPost:
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "closeSessionRequest") {
			_, id, _ := strings.Cut(string(body), "<sessionId>")
			id, _, _ = strings.Cut(id, "</sessionId>")
			f.closed = append(f.closed, id)
			return
		}
		f.logins++
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		const env = `<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" ` +
			`xmlns:com="http://www.extremenetworks.com/XMLSchema/xos/common"><SOAP-ENV:Body>`
		if !strings.Contains(string(body), "<ns0:username>admin</ns0:username>") || !strings.Contains(string(body), "<![CDATA["+exosPass+"]]>") {
			_, _ = io.WriteString(w, env+`<SOAP-ENV:Fault><faultcode>SOAP-ENV:Client</faultcode><faultstring>Authetication Failed</faultstring></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>`)
			return
		}
		w.Header().Set("Set-Cookie", "x-auth-token=jwt; Path=/; Httponly")
		_, _ = io.WriteString(w, env+`<com:openSessionReply><session><username>admin</username><password></password>`+
			fmt.Sprintf(`<sessionId>sid-%d</sessionId>`, f.logins)+`<accessRight>readWrite</accessRight></session></com:openSessionReply></SOAP-ENV:Body></SOAP-ENV:Envelope>`)
	case r.URL.Path == "/app/login":
		body, _ := io.ReadAll(r.Body)
		f.bodies = append(f.bodies, string(body))
	case strings.HasPrefix(r.URL.Path, "/app/"):
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		f.cookie = r.Header.Get("Cookie")
		_, _ = io.WriteString(w, "[]")
	default:
		http.NotFound(w, r)
	}
}

func (e *env) addEXOS(password string) (*fakeChalet, int64) {
	e.t.Helper()
	fake := &fakeChalet{}
	srv := httptest.NewServer(fake)
	e.t.Cleanup(srv.Close)
	ctx := context.Background()
	d := &store.Device{Name: "exos", Kind: store.KindEXOS, URL: srv.URL, OpenMode: store.OpenInherit,
		Isolation: store.IsolationSandbox, TLSMode: store.TLSAuto}
	if err := e.db.CreateDevice(ctx, d); err != nil {
		e.t.Fatal(err)
	}
	if password != "" {
		enc, err := devices.EncryptCredentials(e.key, d, devices.Credentials{Username: "admin", Password: password})
		if err != nil {
			e.t.Fatal(err)
		}
		if err := e.db.SetDeviceCredentials(ctx, d.ID, enc); err != nil {
			e.t.Fatal(err)
		}
	}
	return fake, d.ID
}

// waitClosed waits for the sessions closed at the switch (in the background).
func (f *fakeChalet) waitClosed(t *testing.T, want string) {
	t.Helper()
	var got string
	for range 100 {
		f.mu.Lock()
		got = strings.Join(f.closed, ",")
		f.mu.Unlock()
		if got == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("closed sessions %q, want %q", got, want)
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestEXOSAutoLogin(t *testing.T) {
	e := setup(t, mockswitch.Options{})
	fake, id := e.addEXOS(exosPass)
	resp, _ := e.openID(id)
	loc := resp.Header.Get("Location")
	base, ok := strings.CutSuffix(loc, "#/dashboard")
	if resp.StatusCode != http.StatusSeeOther || !ok {
		t.Fatalf("open: %d %q", resp.StatusCode, loc)
	}
	resp, body := e.do("GET", base, "", doc)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox allow-scripts") ||
		!strings.Contains(body, base+"__ersproxy/shim.js") {
		t.Fatalf("page: %d %v\n%s", resp.StatusCode, resp.Header, body)
	}
	_, shim := e.do("GET", base+"__ersproxy/shim.js", "", map[string]string{"Sec-Fetch-Dest": "script"})
	for _, want := range []string{`"s:login":"admin"`, `"s:loginPass":""`, `"s:soapSessionId":"sid-1"`, `"s:accessRight":"readWrite"`,
		`"l:ipAddr":"127.0.0.1"`, `var hosts = ["127.0.0.1"];`,
		// a missing key is undefined as a property (Chalet tests for that)
		`return v === null ? undefined : v;`} {
		if !strings.Contains(shim, want) {
			t.Errorf("shim lacks %s", want)
		}
	}
	// The password never reaches the browser, in any spelling.
	secret := basic("admin", exosPass)
	for _, bad := range []string{exosPass, `p\u0026\u003cw`, strings.TrimPrefix(secret, "Basic "), "jwt"} {
		if strings.Contains(shim, bad) || strings.Contains(body, bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
	// File API: the page's empty password becomes the stored login, another
	// login passes unchanged, and the browser's own Authorization is dropped.
	for _, h := range []map[string]string{
		{pageAuthHeader: basic("admin", "")},
		{pageAuthHeader: basic("guest", "")},
		{pageAuthHeader: basic("admin", "typed")},
		{"Authorization": basic("portal", "proxy-secret")},
	} {
		h["Sec-Fetch-Dest"] = "empty"
		e.do("GET", base+"app/filelist/", "", h)
	}
	fake.mu.Lock()
	if want := []string{secret, basic("guest", ""), basic("admin", "typed"), ""}; strings.Join(fake.auth, "|") != strings.Join(want, "|") {
		t.Errorf("Authorization at the switch: %q", fake.auth)
	}
	if fake.marker || !strings.Contains(fake.cookie, "x-auth-token=jwt") {
		t.Errorf("marker %v, cookie %q", fake.marker, fake.cookie)
	}
	fake.mu.Unlock()
	// Login to the file API: the same rule, applied to the JSON body.
	for _, b := range []string{`{"username":"admin","password":""}`, `{"username":"guest","password":""}`, `{"username":"admin","password":"typed"}`, `no json`} {
		e.do("POST", base+"app/login", b, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Dest": "empty"})
	}
	fake.mu.Lock()
	want, _ := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{"admin", exosPass})
	if len(fake.bodies) != 4 || fake.bodies[0] != string(want) || fake.bodies[1] != `{"username":"guest","password":""}` ||
		fake.bodies[2] != `{"username":"admin","password":"typed"}` || fake.bodies[3] != "no json" {
		t.Errorf("app logins at the switch: %q", fake.bodies)
	}
	fake.mu.Unlock()
	// The file manager deletes with DELETE.
	resp, _ = e.do("OPTIONS", base+"app/file/x", "", map[string]string{"Access-Control-Request-Headers": "x-ersproxy-authorization"})
	if !strings.Contains(resp.Header.Get("Access-Control-Allow-Methods"), "DELETE") {
		t.Errorf("preflight %v", resp.Header)
	}

	// Opening again reuses the session; after a logout in Chalet it logs in anew.
	if resp, _ = e.openID(id); resp.Header.Get("Location") != loc || fake.logins != 1 {
		t.Errorf("reopen: %q, %d logins", resp.Header.Get("Location"), fake.logins)
	}
	resp, _ = e.do("POST", base+"__ersproxy/storage", "9999999999999999\n{}", map[string]string{"Content-Type": "text/plain"})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("storage: %d", resp.StatusCode)
	}
	fake.waitClosed(t, "sid-1") // Chalet does not close a session it was given
	if resp, _ = e.openID(id); resp.Header.Get("Location") == loc || !strings.HasSuffix(resp.Header.Get("Location"), "#/dashboard") || fake.logins != 2 {
		t.Errorf("open after logout: %q, %d logins", resp.Header.Get("Location"), fake.logins)
	}
	// A session of a login page counts as well; a changed device ends it.
	next, _, _ := strings.Cut(resp.Header.Get("Location"), "#")
	e.do("POST", next+"__ersproxy/storage", "9999999999999999\n"+`{"s:login":"admin","s:soapSessionId":"a<b"}`, map[string]string{"Content-Type": "text/plain"})
	fake.waitClosed(t, "sid-1,sid-2")
	e.proxy.ForgetDevice(id)
	fake.waitClosed(t, "sid-1,sid-2,a&lt;b")
}

// Without a login, or with a rejected one, Chalet's own login page opens.
func TestEXOSLoginPage(t *testing.T) {
	for _, pass := range []string{"", "wrong", "a]]>b"} {
		e := setup(t, mockswitch.Options{})
		fake, id := e.addEXOS(pass)
		resp, _ := e.openID(id)
		loc := resp.Header.Get("Location")
		if resp.StatusCode != http.StatusSeeOther || strings.Contains(loc, "#") {
			t.Errorf("%q: open %d %q", pass, resp.StatusCode, loc)
		}
		want := 0
		if pass == "wrong" {
			want = 1
		}
		if fake.logins != want {
			t.Errorf("%q: %d logins, want %d", pass, fake.logins, want)
		}
		_, shim := e.do("GET", loc+"__ersproxy/shim.js", "", map[string]string{"Sec-Fetch-Dest": "script"})
		if strings.Contains(shim, "s:login") {
			t.Errorf("%q: page storage has a login", pass)
		}
	}
}
