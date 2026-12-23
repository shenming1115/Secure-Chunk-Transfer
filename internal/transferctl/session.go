package transferctl

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/transferctl/consoleui"
)

// SessionViewSource exposes observations only, deliberately without Command.
type SessionViewSource interface {
	Snapshot(context.Context) (SessionSnapshot, error)
}

type sessionNoControl struct{}

func (sessionNoControl) Snapshot() ConsoleStatus { return ConsoleStatus{} }
func (sessionNoControl) Command(string, string, uint64) (batch.ControlState, error) {
	return batch.ControlState{}, errors.New("session_view_read_only")
}

// NewSessionHandler reuses the console's loopback, origin, authentication,
// session, CSRF and security-header implementation. No control route is mounted.
func NewSessionHandler(source SessionViewSource, token []byte, host string) (*ConsoleHandler, error) {
	return NewSessionHandlerWithOptions(source, token, host, DefaultSessionAuthOptions())
}

// NewSessionHandlerWithOptions changes session-view authentication only; the
// batch console retains its existing independent cookie and twelve-hour TTL.
func NewSessionHandlerWithOptions(source SessionViewSource, token []byte, host string, options SessionAuthOptions) (*ConsoleHandler, error) {
	if source == nil {
		return nil, errors.New("session_source_required")
	}
	if err := ValidateSessionAuthOptions(options); err != nil {
		return nil, err
	}
	h, err := NewConsoleHandler(sessionNoControl{}, token, host)
	if err != nil {
		return nil, err
	}
	nonce, err := randomConsoleValue()
	if err != nil {
		return nil, errors.New("session_authentication_unavailable")
	}
	h.sessionAuth = newSessionAuthPolicy(options, nonce)
	h.sessionView = source
	h.cookieName = "transfer_session_view_session"
	h.assets = consoleui.SessionHandler()
	return h, nil
}

func (h *ConsoleHandler) serveSessionView(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost {
		consoleError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	switch r.URL.Path {
	case "/api/session":
		if r.Method != http.MethodPost {
			consoleError(w, 405, "Method not allowed")
			return
		}
		h.login(w, r)
	case "/api/logout":
		if r.Method != http.MethodPost {
			consoleError(w, 405, "Method not allowed")
			return
		}
		s, ok := h.session(r)
		if !ok {
			consoleError(w, 401, "Sign in required")
			return
		}
		if !hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) {
			consoleError(w, 403, "CSRF token required")
			return
		}
		c, _ := r.Cookie(h.sessionCookieName())
		h.mu.Lock()
		delete(h.sessions, c.Value)
		h.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: h.sessionCookieName(), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		consoleJSON(w, 200, map[string]bool{"ok": true})
	case "/api/loading":
		if r.Method != http.MethodGet {
			consoleError(w, 405, "Method not allowed")
			return
		}
		if _, ok := h.session(r); !ok {
			consoleError(w, 401, "Sign in required")
			return
		}
		status := SessionLoadingStatus{Ready: true, Phase: "ready", Percent: 100}
		if source, ok := h.sessionView.(interface{ LoadingStatus() SessionLoadingStatus }); ok {
			status = source.LoadingStatus()
		}
		consoleJSON(w, 200, status)
	case "/api/status":
		if r.Method != http.MethodGet {
			consoleError(w, 405, "Method not allowed")
			return
		}
		s, ok := h.session(r)
		if !ok {
			consoleError(w, 401, "Sign in required")
			return
		}
		v, err := h.sessionView.Snapshot(r.Context())
		if err != nil {
			// Filesystem/HTTP errors can contain paths, URLs or credentials.
			consoleError(w, 503, "Session evidence unavailable")
			return
		}
		payload := struct {
			SessionSnapshot
			CSRFToken string `json:"csrf_token"`
		}{v, s.csrf}
		// Evidence is untrusted, even when its field names are whitelisted.
		// Never echo the independent login credential if a hostile record copies
		// it into an otherwise public ID, reason, warning or map key.
		encoded, err := json.Marshal(payload)
		if err != nil {
			consoleError(w, 503, "Session evidence unavailable")
			return
		}
		var public any
		if json.Unmarshal(encoded, &public) != nil {
			consoleError(w, 503, "Session evidence unavailable")
			return
		}
		public = scrubSessionCredential(public, sessionID(string(h.token)))
		consoleJSON(w, 200, scrubSessionCredential(public, string(h.token)))
	default:
		if r.Method == http.MethodPost {
			consoleError(w, 405, "Read-only session view")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		h.assets.ServeHTTP(w, r)
	}
}

func scrubSessionCredential(value any, credential string) any {
	clean := func(s string) string {
		if credential != "" {
			s = strings.ReplaceAll(s, credential, "[redacted]")
			s = strings.ReplaceAll(s, ShortID(credential), "[redacted]")
		}
		return s
	}
	switch v := value.(type) {
	case string:
		return clean(v)
	case []any:
		for i, item := range v {
			v[i] = scrubSessionCredential(item, credential)
		}
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[clean(key)] = scrubSessionCredential(item, credential)
		}
		return out
	}
	return value
}
