package transferctl

import (
	"errors"
	"strings"
	"time"
)

const (
	DefaultSessionTTL         = 8 * time.Hour
	DefaultSessionIdleTimeout = 2 * time.Hour
	MaxSessionAuthDuration    = 24 * time.Hour
)

type SessionAuthOptions struct {
	SessionTTL  time.Duration
	IdleTimeout time.Duration
}

func DefaultSessionAuthOptions() SessionAuthOptions {
	return SessionAuthOptions{SessionTTL: DefaultSessionTTL, IdleTimeout: DefaultSessionIdleTimeout}
}

func ValidateSessionAuthOptions(options SessionAuthOptions) error {
	if options.SessionTTL <= 0 || options.SessionTTL > MaxSessionAuthDuration || options.IdleTimeout <= 0 || options.IdleTimeout > MaxSessionAuthDuration {
		return errors.New("session_auth_duration_must_be_positive_and_at_most_24h")
	}
	return nil
}

type sessionAuthPolicy struct {
	options SessionAuthOptions
	nonce   string
	now     func() time.Time
}

func newSessionAuthPolicy(options SessionAuthOptions, nonce string) *sessionAuthPolicy {
	return &sessionAuthPolicy{options: options, nonce: nonce, now: time.Now}
}

func (h *ConsoleHandler) sessionNow() time.Time {
	if h.sessionAuth != nil {
		return h.sessionAuth.now()
	}
	return time.Now()
}

func (h *ConsoleHandler) sessionIdentifier(random string) string {
	if h.sessionAuth != nil {
		return h.sessionAuth.nonce + "." + random
	}
	return random
}

func (h *ConsoleHandler) newConsoleSession(csrf string, now time.Time) consoleSession {
	if h.sessionAuth != nil {
		return consoleSession{csrf: csrf, expires: now.Add(h.sessionAuth.options.SessionTTL), lastSeen: now, processNonce: h.sessionAuth.nonce}
	}
	return consoleSession{csrf: csrf, expires: now.Add(12 * time.Hour)}
}

func (h *ConsoleHandler) sessionExpired(session consoleSession, now time.Time) bool {
	if h.sessionAuth == nil {
		return now.After(session.expires)
	}
	return session.processNonce != h.sessionAuth.nonce || session.lastSeen.IsZero() || !now.Before(session.expires) || now.Sub(session.lastSeen) >= h.sessionAuth.options.IdleTimeout
}

func (h *ConsoleHandler) sessionViewSession(cookie string) (consoleSession, bool) {
	if !strings.HasPrefix(cookie, h.sessionAuth.nonce+".") {
		return consoleSession{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	session, exists := h.sessions[cookie]
	now := h.sessionNow()
	if !exists || h.sessionExpired(session, now) {
		delete(h.sessions, cookie)
		return consoleSession{}, false
	}
	// Authenticated refreshes count as activity, but never extend expires.
	session.lastSeen = now
	h.sessions[cookie] = session
	return session, true
}

func (h *ConsoleHandler) sessionCookieMaxAge() int {
	if h.sessionAuth == nil {
		return 43200
	}
	// The server retains precise duration checks. Browser cookies use whole
	// seconds, rounded upward for a positive subsecond test configuration.
	return int((h.sessionAuth.options.SessionTTL + time.Second - 1) / time.Second)
}
