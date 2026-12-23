package transferctl

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sessionAuthRequest(h *ConsoleHandler, method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://"+h.host+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:45678"
	r.Header.Set("Origin", "http://"+h.host)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", csrf)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func sessionAuthLogin(t *testing.T, h *ConsoleHandler) (*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": string(h.token)})
	w := sessionAuthRequest(h, http.MethodPost, "/api/session", string(body), nil, "")
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("login status=%d", w.Code)
	}
	var response struct {
		CSRF string `json:"csrf_token"`
	}
	if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.CSRF == "" {
		t.Fatal("login did not create a CSRF token")
	}
	return w.Result().Cookies()[0], response.CSRF
}

func sessionAuthHandler(t *testing.T, options SessionAuthOptions, now *time.Time) *ConsoleHandler {
	t.Helper()
	h, err := NewSessionHandlerWithOptions(testSessionSource{}, []byte(strings.Repeat("synthetic-login-token-", 2)), "127.0.0.1:8788", options)
	if err != nil {
		t.Fatal(err)
	}
	h.sessionAuth.now = func() time.Time { return *now }
	return h
}

func TestSessionAuthDefaultsAndDurationBounds(t *testing.T) {
	defaults := DefaultSessionAuthOptions()
	if defaults.SessionTTL != 8*time.Hour || defaults.IdleTimeout != 2*time.Hour {
		t.Fatalf("unexpected default policy: %+v", defaults)
	}
	for _, options := range []SessionAuthOptions{
		{SessionTTL: 0, IdleTimeout: time.Hour},
		{SessionTTL: -time.Second, IdleTimeout: time.Hour},
		{SessionTTL: 24*time.Hour + time.Nanosecond, IdleTimeout: time.Hour},
		{SessionTTL: time.Hour, IdleTimeout: 0},
		{SessionTTL: time.Hour, IdleTimeout: -time.Second},
		{SessionTTL: time.Hour, IdleTimeout: 24*time.Hour + time.Nanosecond},
	} {
		if ValidateSessionAuthOptions(options) == nil {
			t.Fatalf("invalid duration accepted: %+v", options)
		}
		if _, err := NewSessionHandlerWithOptions(testSessionSource{}, []byte(strings.Repeat("x", 40)), "127.0.0.1:8788", options); err == nil {
			t.Fatal("constructor skipped duration validation")
		}
	}
	for _, options := range []SessionAuthOptions{
		{SessionTTL: time.Nanosecond, IdleTimeout: time.Nanosecond},
		{SessionTTL: time.Minute, IdleTimeout: 24 * time.Hour},
		{SessionTTL: 24 * time.Hour, IdleTimeout: 24 * time.Hour},
	} {
		if err := ValidateSessionAuthOptions(options); err != nil {
			t.Fatalf("positive independent duration rejected: %+v", options)
		}
	}
}

func TestSessionAuthAbsoluteTTLExpiryAndCookieFlags(t *testing.T) {
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	start := now
	h := sessionAuthHandler(t, SessionAuthOptions{SessionTTL: 20 * time.Minute, IdleTimeout: 15 * time.Minute}, &now)
	if w := sessionAuthRequest(h, "GET", "/api/status", "", nil, ""); w.Code != 401 {
		t.Fatalf("unauthenticated status=%d", w.Code)
	}
	cookie, csrf := sessionAuthLogin(t, h)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || cookie.MaxAge != 1200 || !strings.HasPrefix(cookie.Value, h.sessionAuth.nonce+".") {
		t.Fatal("session cookie policy changed")
	}
	for _, elapsed := range []time.Duration{10 * time.Minute, 19 * time.Minute} {
		now = start.Add(elapsed)
		w := sessionAuthRequest(h, "GET", "/api/status", "", cookie, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), csrf) {
			t.Fatalf("active session status=%d", w.Code)
		}
		if h.sessions[cookie.Value].expires != start.Add(20*time.Minute) {
			t.Fatal("refresh extended absolute TTL")
		}
	}
	now = start.Add(20 * time.Minute)
	if w := sessionAuthRequest(h, "GET", "/api/status", "", cookie, ""); w.Code != 401 {
		t.Fatalf("TTL boundary status=%d", w.Code)
	}
	if _, exists := h.sessions[cookie.Value]; exists {
		t.Fatal("expired session retained")
	}
}

func TestSessionAuthIdleExpirySlidesWithoutExtendingTTL(t *testing.T) {
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	start := now
	h := sessionAuthHandler(t, DefaultSessionAuthOptions(), &now)
	cookie, _ := sessionAuthLogin(t, h)
	now = start.Add(2*time.Hour - time.Nanosecond)
	if w := sessionAuthRequest(h, "GET", "/api/status", "", cookie, ""); w.Code != 200 {
		t.Fatalf("before idle expiry status=%d", w.Code)
	}
	lastActivity := now
	if h.sessions[cookie.Value].expires != start.Add(8*time.Hour) {
		t.Fatal("idle refresh changed absolute expiry")
	}
	now = lastActivity.Add(2 * time.Hour)
	if w := sessionAuthRequest(h, "GET", "/api/status", "", cookie, ""); w.Code != 401 {
		t.Fatalf("idle boundary status=%d", w.Code)
	}
}

func TestSessionAuthProcessNonceRejectsPriorProcessCookie(t *testing.T) {
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	first := sessionAuthHandler(t, DefaultSessionAuthOptions(), &now)
	cookie, _ := sessionAuthLogin(t, first)
	second := sessionAuthHandler(t, DefaultSessionAuthOptions(), &now)
	if first.sessionAuth.nonce == second.sessionAuth.nonce {
		t.Fatal("process nonce was reused")
	}
	if w := sessionAuthRequest(second, "GET", "/api/status", "", cookie, ""); w.Code != 401 {
		t.Fatalf("old cookie after restart status=%d", w.Code)
	}
	// Even accidental session-map carryover must not bypass the new nonce.
	second.sessions[cookie.Value] = first.sessions[cookie.Value]
	if w := sessionAuthRequest(second, "GET", "/api/status", "", cookie, ""); w.Code != 401 {
		t.Fatal("copied prior-process session accepted")
	}
	renamed := *cookie
	renamed.Value = second.sessionAuth.nonce + "." + strings.SplitN(cookie.Value, ".", 2)[1]
	second.sessions[renamed.Value] = first.sessions[cookie.Value]
	if w := sessionAuthRequest(second, "GET", "/api/status", "", &renamed, ""); w.Code != 401 {
		t.Fatal("renamed cookie bypassed stored process binding")
	}
}

type sessionAuthNamedSource struct{ id string }

func (s sessionAuthNamedSource) Snapshot(context.Context) (SessionSnapshot, error) {
	return SessionSnapshot{SessionID: s.id}, nil
}

func TestSessionAuthRefreshAndSourceChangeKeepLogin(t *testing.T) {
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	h := sessionAuthHandler(t, DefaultSessionAuthOptions(), &now)
	cookie, csrf := sessionAuthLogin(t, h)
	nonce, expiry := h.sessionAuth.nonce, h.sessions[cookie.Value].expires
	for _, id := range []string{"scenario-one", "scenario-two"} {
		h.sessionView = sessionAuthNamedSource{id: id}
		now = now.Add(time.Minute)
		w := sessionAuthRequest(h, "GET", "/api/status", "", cookie, "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), id) || !strings.Contains(w.Body.String(), csrf) || h.sessionAuth.nonce != nonce || h.sessions[cookie.Value].expires != expiry {
			t.Fatal("same-process source change reset authentication")
		}
	}
	if w := sessionAuthRequest(h, "POST", "/api/logout", "{}", cookie, ""); w.Code != 403 {
		t.Fatal("logout omitted CSRF validation")
	}
	if w := sessionAuthRequest(h, "POST", "/api/logout", "{}", cookie, csrf); w.Code != 200 {
		t.Fatal("authenticated logout failed")
	}
	if w := sessionAuthRequest(h, "GET", "/api/status", "", cookie, ""); w.Code != 401 {
		t.Fatal("logged-out cookie remained valid")
	}
}

func TestSessionAuthRetainsLoginRateLimit(t *testing.T) {
	now := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	h := sessionAuthHandler(t, DefaultSessionAuthOptions(), &now)
	for attempt := 1; attempt <= 31; attempt++ {
		w := sessionAuthRequest(h, "POST", "/api/session", `{"token":"incorrect-synthetic-token"}`, nil, "")
		want := 401
		if attempt > 30 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("attempt=%d status=%d want=%d", attempt, w.Code, want)
		}
	}
	now = now.Add(time.Minute + time.Nanosecond)
	sessionAuthLogin(t, h)
}

func TestSessionAuthDoesNotChangeBatchConsolePolicy(t *testing.T) {
	h, err := NewConsoleHandler(sessionNoControl{}, []byte(strings.Repeat("batch-synthetic-token-", 2)), "127.0.0.1:8787")
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	cookie, _ := sessionAuthLogin(t, h)
	created := h.sessions[cookie.Value]
	if h.sessionAuth != nil || cookie.Name != "transfer_console_session" || cookie.MaxAge != 43200 || strings.Contains(cookie.Value, ".") || created.expires.Before(before.Add(12*time.Hour)) || !created.lastSeen.IsZero() || created.processNonce != "" {
		t.Fatal("batch console policy changed")
	}
}
