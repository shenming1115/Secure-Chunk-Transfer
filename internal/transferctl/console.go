package transferctl

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/transferctl/consoleui"
)

type ConsoleSource interface {
	Snapshot() ConsoleStatus
	Command(string, string, uint64) (batch.ControlState, error)
}
type consoleSession struct {
	csrf         string
	expires      time.Time
	lastSeen     time.Time
	processNonce string
}
type ConsoleHandler struct {
	source        ConsoleSource
	token         []byte
	host          string
	mu            sync.Mutex
	sessions      map[string]consoleSession
	loginWindow   time.Time
	loginAttempts int
	assets        http.Handler
	features      ConsoleFeatures
	featureMu     sync.Mutex
	preflightBusy bool
	sessionView   SessionViewSource
	cookieName    string
	sessionAuth   *sessionAuthPolicy
}

func NewConsoleHandler(source ConsoleSource, token []byte, host string) (*ConsoleHandler, error) {
	name, port, err := net.SplitHostPort(host)
	if err != nil || port == "" || net.ParseIP(name) == nil || !net.ParseIP(name).IsLoopback() {
		return nil, errors.New("console host must be an explicit loopback address and port")
	}
	if source == nil || len(token) < 32 {
		return nil, errors.New("console source and independent token are required")
	}
	return &ConsoleHandler{source: source, token: append([]byte(nil), token...), host: host, sessions: map[string]consoleSession{}, assets: consoleui.Handler()}, nil
}
func randomConsoleValue() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func consoleJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func consoleError(w http.ResponseWriter, status int, message string) {
	consoleJSON(w, status, map[string]string{"error": message})
}
func (h *ConsoleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || net.ParseIP(remote) == nil || !net.ParseIP(remote).IsLoopback() || r.Host != h.host {
		consoleError(w, 403, "Loopback host required")
		return
	}
	origin := r.Header.Get("Origin")
	if origin != "" && origin != "http://"+h.host {
		consoleError(w, 403, "Origin rejected")
		return
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		consoleError(w, 403, "Cross-site request rejected")
		return
	}
	if r.Method == http.MethodPost && origin != "http://"+h.host {
		consoleError(w, 403, "Origin required")
		return
	}
	if h.sessionView != nil {
		h.serveSessionView(w, r)
		return
	}
	switch r.URL.Path {
	case "/api/session":
		if r.Method != http.MethodPost {
			consoleError(w, 405, "Method not allowed")
			return
		}
		h.login(w, r)
	case "/api/status":
		if r.Method != http.MethodGet {
			consoleError(w, 405, "Method not allowed")
			return
		}
		session, ok := h.session(r)
		if !ok {
			consoleError(w, 401, "Sign in required")
			return
		}
		v := h.source.Snapshot()
		v.CSRFToken = session.csrf
		consoleJSON(w, 200, v)
	case "/api/control":
		if r.Method != http.MethodPost {
			consoleError(w, 405, "Method not allowed")
			return
		}
		session, ok := h.session(r)
		if !ok {
			consoleError(w, 401, "Sign in required")
			return
		}
		if !hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.csrf)) {
			consoleError(w, 403, "CSRF token required")
			return
		}
		var req struct {
			Action     string `json:"action"`
			TaskID     string `json:"task_id"`
			Generation uint64 `json:"generation"`
		}
		if err := decodeConsole(r, &req); err != nil {
			consoleError(w, 400, "Invalid control request")
			return
		}
		if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
			consoleError(w, 400, "Invalid control action")
			return
		}
		v, err := h.source.Command(req.TaskID, req.Action, req.Generation)
		if err != nil {
			switch {
			case errors.Is(err, batch.ErrControlConflict):
				consoleError(w, 409, "State changed; refresh before retrying")
			case errors.Is(err, batch.ErrControlOffline):
				consoleError(w, 409, "Runner disconnected; restart it with the saved checkpoint")
			case errors.Is(err, batch.ErrControlTerminal):
				consoleError(w, 409, "Completed transfers cannot be changed")
			default:
				consoleError(w, 400, "Control request could not be applied")
			}
			return
		}
		consoleJSON(w, 200, map[string]any{"accepted": true, "generation": v.Generation, "state": v.Batch.Phase})
	default:
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if h.serveFeature(w, r) {
				return
			}
			http.NotFound(w, r)
			return
		}
		h.assets.ServeHTTP(w, r)
	}
}
func decodeConsole(r *http.Request, v any) error {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		return errors.New("JSON required")
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 4097))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func (h *ConsoleHandler) session(r *http.Request) (consoleSession, bool) {
	c, err := r.Cookie(h.sessionCookieName())
	if err != nil {
		return consoleSession{}, false
	}
	if h.sessionAuth != nil {
		return h.sessionViewSession(c.Value)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[c.Value]
	if ok && time.Now().After(s.expires) {
		delete(h.sessions, c.Value)
		ok = false
	}
	return s, ok
}
func (h *ConsoleHandler) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeConsole(r, &req); err != nil {
		consoleError(w, 400, "Invalid session request")
		return
	}
	now := h.sessionNow()
	h.mu.Lock()
	if now.Sub(h.loginWindow) > time.Minute {
		h.loginWindow = now
		h.loginAttempts = 0
	}
	h.loginAttempts++
	blocked := h.loginAttempts > 30
	h.mu.Unlock()
	if blocked {
		consoleError(w, 429, "Too many sign-in attempts; try again later")
		return
	}
	if !hmac.Equal([]byte(req.Token), h.token) {
		consoleError(w, 401, "Invalid console token")
		return
	}
	id, err := randomConsoleValue()
	if err != nil {
		consoleError(w, 500, "Session could not be created")
		return
	}
	csrf, err := randomConsoleValue()
	if err != nil {
		consoleError(w, 500, "Session could not be created")
		return
	}
	id = h.sessionIdentifier(id)
	h.mu.Lock()
	for id, s := range h.sessions {
		if h.sessionExpired(s, now) {
			delete(h.sessions, id)
		}
	}
	if len(h.sessions) >= 64 {
		h.mu.Unlock()
		consoleError(w, 429, "Session capacity reached")
		return
	}
	h.sessions[id] = h.newConsoleSession(csrf, now)
	h.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: h.sessionCookieName(), Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: h.sessionCookieMaxAge()})
	consoleJSON(w, 200, map[string]string{"csrf_token": csrf})
}

func (h *ConsoleHandler) sessionCookieName() string {
	if h.cookieName != "" {
		return h.cookieName
	}
	return "transfer_console_session"
}
