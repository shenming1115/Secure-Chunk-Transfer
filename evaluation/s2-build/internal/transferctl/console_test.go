package transferctl

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/capstone/secure-transfer/internal/batch"
)

type consoleTestSource struct {
	commands int
	err      error
}

func (s *consoleTestSource) Snapshot() ConsoleStatus {
	return ConsoleStatus{Authenticated: true, ConnectionState: Connected, Batch: ConsoleBatch{ID: "safe-id", State: "running", Generation: 2}, Files: []ConsoleFile{}, Agents: []ConsoleAgent{}, Events: []ConsoleEvent{}}
}
func (s *consoleTestSource) Command(task, action string, generation uint64) (batch.ControlState, error) {
	s.commands++
	if s.err != nil {
		return batch.ControlState{}, s.err
	}
	return batch.ControlState{Generation: 3, Batch: batch.TaskControl{Phase: "paused"}}, nil
}
func consoleRequest(h http.Handler, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", "http://127.0.0.1:8787")
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestConsoleSessionOriginCSRFAndConflict(t *testing.T) {
	s := &consoleTestSource{}
	token := strings.Repeat("a", 43)
	h, e := NewConsoleHandler(s, []byte(token), "127.0.0.1:8787")
	if e != nil {
		t.Fatal(e)
	}
	if w := consoleRequest(h, "GET", "/api/status", "", nil, ""); w.Code != 401 || strings.Contains(w.Body.String(), "safe-id") {
		t.Fatalf("unauthenticated status %d %s", w.Code, w.Body)
	}
	w := consoleRequest(h, "POST", "/api/session", `{"token":"`+token+`"}`, nil, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie")
	}
	var login struct {
		CSRF string `json:"csrf_token"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &login); e != nil || login.CSRF == "" {
		t.Fatal(e)
	}
	w = consoleRequest(h, "POST", "/api/control", `{"action":"pause","generation":2}`, cookies[0], "")
	if w.Code != 403 || s.commands != 0 {
		t.Fatal("CSRF bypassed")
	}
	w = consoleRequest(h, "POST", "/api/control", `{"action":"pause","generation":2}`, cookies[0], login.CSRF)
	if w.Code != 200 || s.commands != 1 {
		t.Fatal(w.Code, w.Body)
	}
	s.err = batch.ErrControlConflict
	w = consoleRequest(h, "POST", "/api/control", `{"action":"pause","generation":1}`, cookies[0], login.CSRF)
	if w.Code != 409 {
		t.Fatal(w.Code, w.Body)
	}
	s.err = errors.New(`C:\private\root secret=my-secret private-key`)
	w = consoleRequest(h, "POST", "/api/control", `{"action":"pause","generation":2}`, cookies[0], login.CSRF)
	if strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "my-secret") {
		t.Fatal("error disclosed source information")
	}
}
func TestConsoleHostAndCrossSiteAreRejected(t *testing.T) {
	h, e := NewConsoleHandler(&consoleTestSource{}, []byte(strings.Repeat("b", 43)), "127.0.0.1:8787")
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct{ host, origin, remote string }{{"evil.example:8787", "http://evil.example:8787", "127.0.0.1:4"}, {"127.0.0.1:8787", "http://evil.example", "127.0.0.1:4"}, {"127.0.0.1:8787", "http://127.0.0.1:8787", "192.0.2.1:4"}} {
		r := httptest.NewRequest("GET", "http://127.0.0.1:8787/api/status", nil)
		r.Host = tc.host
		r.RemoteAddr = tc.remote
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("hostguard bypass %+v %d", tc, w.Code)
		}
	}
	if _, e = NewConsoleHandler(&consoleTestSource{}, []byte(strings.Repeat("b", 43)), "0.0.0.0:8787"); e == nil {
		t.Fatal("nonloopback accepted")
	}
}
func TestConsoleStatusIsSafeWhitelist(t *testing.T) {
	h, e := NewConsoleHandler(&consoleTestSource{}, []byte(strings.Repeat("a", 43)), "127.0.0.1:8787")
	if e != nil {
		t.Fatal(e)
	}
	w := consoleRequest(h, "POST", "/api/session", `{"token":"`+strings.Repeat("a", 43)+`"}`, nil, "")
	w = consoleRequest(h, "GET", "/api/status", "", w.Result().Cookies()[0], "")
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	for _, bad := range []string{"state_root", "private_key", "capability_token", "evidence", "scheduler_trace", "sources", "signature", "secret"} {
		if strings.Contains(w.Body.String(), bad) {
			t.Fatalf("unsafe DTO field %s", bad)
		}
	}
	if !strings.Contains(w.Body.String(), `"files":[]`) {
		t.Fatal("empty lists must be arrays")
	}
}
