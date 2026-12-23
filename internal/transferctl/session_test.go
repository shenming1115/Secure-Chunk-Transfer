package transferctl

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type testSessionSource struct{ err error }

func (s testSessionSource) Snapshot(context.Context) (SessionSnapshot, error) {
	return SessionSnapshot{Mode: "replay", Lanes: []SessionLane{{ID: "r1", State: "verified"}}}, s.err
}

type hostileSessionSource struct{ token string }

func (s hostileSessionSource) Snapshot(context.Context) (SessionSnapshot, error) {
	return SessionSnapshot{SessionID: sessionID(s.token), Warnings: []string{"path/" + s.token, ShortID(s.token)}, Agents: []SessionAgent{{ID: "a1", Evidence: map[string]int{s.token: 1}}}}, nil
}

func TestSessionHandlerScrubsLoginCredentialInHostileEvidence(t *testing.T) {
	token := strings.Repeat("synthetic-login-value", 2)
	h, err := NewSessionHandler(hostileSessionSource{token}, []byte(token), "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	cookie, _ := sessionAuthLogin(t, h)
	r := httptest.NewRequest("GET", "http://127.0.0.1:8788/api/status", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), ShortID(token)) || strings.Contains(w.Body.String(), sessionID(token)) {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestSessionHandlerReadOnlyAuthentication(t *testing.T) {
	token := []byte(strings.Repeat("independent-login-value-", 2))
	for _, host := range []string{"0.0.0.0:8788", "192.0.2.1:8788", "localhost:8788", "[::]:8788"} {
		if _, err := NewSessionHandler(testSessionSource{}, token, host); err == nil {
			t.Fatalf("accepted non-explicit-loopback %s", host)
		}
	}
	h, err := NewSessionHandler(testSessionSource{}, token, "127.0.0.1:8788")
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewConsoleHandler(sessionNoControl{}, token, "127.0.0.1:8787")
	if err != nil || legacy.sessionCookieName() == h.sessionCookieName() {
		t.Fatal("batch and session view cookies would collide across ports")
	}
	request := func(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:8788"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:45678"
		r.Header.Set("Origin", "http://127.0.0.1:8788")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := request("GET", "/api/status", "", nil, ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	login := request("POST", "/api/session", `{"token":"`+string(token)+`"}`, nil, "")
	if login.Code != 200 || len(login.Result().Cookies()) != 1 {
		t.Fatal(login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	w := request("GET", "/api/status", "", cookie, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), string(token)) || !strings.Contains(w.Body.String(), `"r1"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "connect-src 'self'") || strings.Contains(w.Header().Get("Content-Security-Policy"), "unsafe-") {
		t.Fatal("weak CSP")
	}
	for _, path := range []string{"/api/control", "/api/preflight", "/api/comparison", "/api/history", "/api/status", "/unknown"} {
		if r := request("POST", path, `{"action":"pause"}`, cookie, ""); r.Code != 405 {
			t.Fatalf("write route %s: %d", path, r.Code)
		}
	}
	for _, method := range []string{"PUT", "PATCH", "DELETE"} {
		if r := request(method, "/api/status", "", cookie, ""); r.Code != 405 {
			t.Fatal(method, r.Code)
		}
	}
	if r := request("POST", "/api/logout", "{}", cookie, ""); r.Code != 403 {
		t.Fatal(r.Code)
	}
	s, _ := h.sessions[cookie.Value]
	if r := request("POST", "/api/logout", "{}", cookie, s.csrf); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := request("GET", "/api/status", "", cookie, ""); r.Code != 401 {
		t.Fatal(r.Code)
	}
}

func TestSessionHandlerErrorsNeverExposePathsOrSecrets(t *testing.T) {
	h, _ := NewSessionHandler(testSessionSource{errors.New("secret-value at C:/private/token")}, []byte(strings.Repeat("x", 40)), "127.0.0.1:8788")
	cookie, _ := sessionAuthLogin(t, h)
	r := httptest.NewRequest("GET", "http://127.0.0.1:8788/api/status", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || strings.Contains(w.Body.String(), "secret-value") || strings.Contains(w.Body.String(), "C:/private") {
		t.Fatal(w.Code, w.Body.String())
	}
}
