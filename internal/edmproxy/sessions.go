package edmproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lan-dot-party/ers-proxy/internal/auth"
	"github.com/lan-dot-party/ers-proxy/internal/store"
)

// maxPerSession limits proxy sessions per login session (every opened or
// reloaded tab creates one).
const maxPerSession = 64

// proxySession is one opened device: the token in /d/{token}/ and the
// switch's cookies. It belongs to one login session and one device.
type proxySession struct {
	token    string
	loginID  string // store.Session.ID (hash of the portal cookie)
	userID   int64
	username string
	device   *store.Device
	created  time.Time
	jar      *jar
	storage  pageStorage
	// basicAuth is the "Authorization" value of the stored login after an
	// automatic login to Chalet (EXOS); it never leaves the server.
	basicAuth string
	// chaletSession is the open SOAP session of Chalet (EXOS), "" if none; the
	// proxy closes it at the switch when the page or the proxy session ends.
	chaletMu      sync.Mutex
	chaletSession string
	// loggedOut is set once the page asked the switch to log out; such a
	// session is not reused.
	loggedOut atomic.Bool
	// lastUsed and validated (last check that the login session still exists)
	// are Unix nanoseconds, updated by concurrent requests.
	lastUsed  atomic.Int64
	validated atomic.Int64
}

func (s *proxySession) idle(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, s.lastUsed.Load()))
}

// registry holds the proxy sessions in memory.
type registry struct {
	mu    sync.Mutex
	byTok map[string]*proxySession
	// ended is called (with mu held, so it must not block) for every session
	// that is removed; may be nil.
	ended func(*proxySession)
}

// drop removes a session; r.mu must be held.
func (r *registry) drop(s *proxySession) {
	if r.byTok[s.token] != s {
		return
	}
	delete(r.byTok, s.token)
	if r.ended != nil {
		r.ended(s)
	}
}

func newRegistry() *registry { return &registry{byTok: map[string]*proxySession{}} }

// create adds a session and evicts the oldest ones of the same login session
// beyond maxPerSession.
func (r *registry) create(loginID string, u *store.User, d *store.Device) *proxySession {
	now := time.Now()
	s := &proxySession{token: auth.RandomToken(16), loginID: loginID, userID: u.ID, username: u.Username,
		device: d, created: now, jar: newJar()}
	s.lastUsed.Store(now.UnixNano())
	s.validated.Store(now.UnixNano())
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byTok[s.token] = s
	var mine []*proxySession
	for _, o := range r.byTok {
		if o.loginID == loginID {
			mine = append(mine, o)
		}
	}
	if len(mine) > maxPerSession {
		sort.Slice(mine, func(i, j int) bool { return mine[i].lastUsed.Load() < mine[j].lastUsed.Load() })
		for _, o := range mine[:len(mine)-maxPerSession] {
			r.drop(o)
		}
	}
	return s
}

// reuseWindow is how long after its last request a proxy session may be
// reused when the same login session opens the same device again (a reload of
// the workspace, "Open in EDM" from the dashboard). The switch keeps its EDM
// session for about 20 minutes; VSP switches allow only a few at a time, so
// opening the device must not log in anew every time.
const reuseWindow = 10 * time.Minute

// reuse returns the most recently used session of loginID for device id that
// was used within reuseWindow and not logged out, or nil.
func (r *registry) reuse(loginID string, id int64, now time.Time) *proxySession {
	r.mu.Lock()
	defer r.mu.Unlock()
	var best *proxySession
	for _, s := range r.byTok {
		if s.loginID != loginID || s.device.ID != id || s.loggedOut.Load() || s.idle(now) > reuseWindow {
			continue
		}
		if best == nil || s.lastUsed.Load() > best.lastUsed.Load() {
			best = s
		}
	}
	return best
}

func (r *registry) get(token string) *proxySession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byTok[token]
}

func (r *registry) remove(token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.byTok[token]; s != nil {
		r.drop(s)
	}
}

// expire removes sessions idle for longer than idle.
func (r *registry) expire(idle time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for _, s := range r.byTok {
		if s.idle(now) > idle {
			r.drop(s)
		}
	}
}

// removeDevice ends all sessions of a device (deleted or changed).
func (r *registry) removeDevice(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.byTok {
		if s.device.ID == id {
			r.drop(s)
		}
	}
}

func (r *registry) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byTok)
}

// jar keeps the cookies a switch sets, on the server. They are never sent to
// the browser; the shim exposes non-HttpOnly ones to document.cookie.
type jar struct {
	mu      sync.Mutex
	cookies map[string]*http.Cookie
}

func newJar() *jar { return &jar{cookies: map[string]*http.Cookie{}} }

// store takes the Set-Cookie headers of a response.
func (j *jar) store(resp *http.Response) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			delete(j.cookies, c.Name)
			continue
		}
		j.cookies[c.Name] = &http.Cookie{Name: c.Name, Value: c.Value, HttpOnly: c.HttpOnly}
	}
}

// value returns the value of one cookie ("" if not set).
func (j *jar) value(name string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if c := j.cookies[name]; c != nil {
		return c.Value
	}
	return ""
}

// header returns the Cookie header for a request to the switch.
func (j *jar) header() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	names := make([]string, 0, len(j.cookies))
	for n := range j.cookies {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+"="+j.cookies[n].Value)
	}
	return strings.Join(parts, "; ")
}

// script returns what document.cookie shows: cookies without HttpOnly.
func (j *jar) script() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	names := make([]string, 0, len(j.cookies))
	for n, c := range j.cookies {
		if !c.HttpOnly {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, n := range names {
		parts = append(parts, n+"="+j.cookies[n].Value)
	}
	return strings.Join(parts, "; ")
}

// set stores a cookie written by page script (document.cookie = …), so the
// switch sees it on the next request like it would without the proxy.
func (j *jar) set(raw string) {
	first := strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
	name, value, ok := strings.Cut(first, "=")
	name = strings.TrimSpace(name)
	if !ok || name == "" || len(name) > 64 || len(value) > 4096 {
		return
	}
	lower := strings.ToLower(raw)
	j.mu.Lock()
	defer j.mu.Unlock()
	if strings.Contains(lower, "max-age=0") || strings.Contains(lower, "max-age=-") || strings.Contains(lower, "expires=thu, 01 jan 1970") {
		delete(j.cookies, name)
		return
	}
	if len(j.cookies) >= 50 {
		return
	}
	j.cookies[name] = &http.Cookie{Name: name, Value: value}
}

// maxPageStorage limits the Web Storage of one proxy session (keys and values
// as JSON).
const maxPageStorage = 64 << 10

// pageStorage keeps localStorage and sessionStorage of the sandboxed EDM
// page, which has no Web Storage of its own (see shimJS). It lives in memory
// with the proxy session and is never sent to the switch.
type pageStorage struct {
	mu   sync.Mutex
	seq  int64
	data string // JSON object of strings ("" = empty)
}

// set takes a snapshot "<seq>\n<JSON object of strings>" from the shim.
// Snapshots may arrive out of order, so an older seq is ignored.
func (s *pageStorage) set(body string) error {
	head, data, ok := strings.Cut(body, "\n")
	seq, err := strconv.ParseInt(head, 10, 64)
	if !ok || err != nil {
		return errors.New("bad storage snapshot")
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(data), &m); err != nil {
		return fmt.Errorf("bad storage snapshot: %w", err)
	}
	out, _ := json.Marshal(m)
	if len(out) > maxPageStorage {
		return errors.New("storage snapshot too large")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq > s.seq {
		s.seq, s.data = seq, string(out)
	}
	return nil
}

// setKey sets one key of the stored object (server side, e.g. the port to
// select). The snapshot sequence stays, so the next snapshot of the page
// replaces it as usual.
func (s *pageStorage) setKey(k, v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]string{}
	if s.data != "" {
		_ = json.Unmarshal([]byte(s.data), &m)
	}
	m[k] = v
	out, _ := json.Marshal(m)
	s.data = string(out)
}

// get returns one key of the stored object ("" if not set).
func (s *pageStorage) get(k string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]string{}
	if s.data != "" {
		_ = json.Unmarshal([]byte(s.data), &m)
	}
	return m[k]
}

// script returns the stored object as JSON for the shim.
func (s *pageStorage) script() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == "" {
		return "{}"
	}
	return s.data
}
