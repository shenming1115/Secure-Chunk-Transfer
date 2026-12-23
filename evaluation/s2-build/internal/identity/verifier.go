package identity

import (
	"errors"
	"sync"
	"time"
)

var ErrReplay = errors.New("Agent signed message replayed")

type ReplayVerifier struct {
	mu         sync.Mutex
	maxAge     time.Duration
	maxEntries int
	seen       map[string]time.Time
}

func NewReplayVerifier(maxAge time.Duration, maxEntries int) *ReplayVerifier {
	if maxAge <= 0 {
		maxAge = 30 * time.Second
	}
	if maxEntries <= 0 {
		maxEntries = 10_000
	}
	return &ReplayVerifier{maxAge: maxAge, maxEntries: maxEntries, seen: make(map[string]time.Time)}
}

func (v *ReplayVerifier) ValidateTimestampAndNonce(agentID, keyID, requestID, sessionID string, timestamp, now time.Time) error {
	if v == nil {
		return errors.New("replay verifier is not configured")
	}
	if agentID == "" || keyID == "" || requestID == "" || timestamp.IsZero() {
		return errors.New("signed Agent identity fields are incomplete")
	}
	if timestamp.Before(now.Add(-v.maxAge)) || timestamp.After(now.Add(v.maxAge)) {
		return errors.New("signed Agent message timestamp is outside acceptance window")
	}
	cacheKey := agentID + "\x00" + keyID + "\x00" + sessionID + "\x00" + requestID
	v.mu.Lock()
	defer v.mu.Unlock()
	for key, expires := range v.seen {
		if !now.Before(expires) {
			delete(v.seen, key)
		}
	}
	if _, exists := v.seen[cacheKey]; exists {
		return ErrReplay
	}
	if len(v.seen) >= v.maxEntries {
		return errors.New("Agent replay cache is full")
	}
	v.seen[cacheKey] = now.Add(v.maxAge)
	return nil
}
