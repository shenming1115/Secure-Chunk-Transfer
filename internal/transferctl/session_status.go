package transferctl

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/receiver"
)

// Receiver observations are separate from Coordinator state. Even a signed
// final status must never promote a late result or change lane result semantics.
type SessionReceiverObservation struct {
	LaneID         string    `json:"lane_id"`
	ObservedAt     time.Time `json:"observed_at"`
	Available      bool      `json:"available"`
	Authentication string    `json:"authentication"`
	Completed      int       `json:"completed"`
	Total          int       `json:"total"`
	FinalVerified  bool      `json:"final_verified"`
	FinalHash      string    `json:"final_hash,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}

func ParseSessionReceivers(text string) (map[string]string, error) {
	out := map[string]string{}
	if text == "" {
		return out, nil
	}
	for _, item := range strings.Split(text, ",") {
		id, raw, ok := strings.Cut(item, "=")
		u, err := url.Parse(raw)
		if !ok || id == "" || safeIdentifier(id) != id || u == nil || err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
			return nil, errors.New("invalid_session_receiver")
		}
		if _, exists := out[id]; exists || len(out) >= 32 {
			return nil, errors.New("invalid_session_receiver")
		}
		out[id] = strings.TrimSuffix(u.String(), "/")
	}
	return out, nil
}

type SessionReceiverSource struct {
	mu             sync.Mutex
	model          *SessionModel
	urls           map[string]string
	secret         []byte
	client         *http.Client
	last           time.Time
	cacheSessionID string
	closed         bool
	observations   []SessionReceiverObservation
}

func NewSessionReceiverSource(m *SessionModel, text string, secret []byte) (*SessionReceiverSource, error) {
	urls, err := ParseSessionReceivers(text)
	if err != nil || m == nil {
		return nil, errors.New("invalid_session_receiver_source")
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: time.Second, MaxIdleConnsPerHost: 1}
	return &SessionReceiverSource{model: m, urls: urls, secret: append([]byte(nil), secret...), client: &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("status_redirect_rejected") }}}, nil
}

func (s *SessionReceiverSource) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.client.CloseIdleConnections()
	clear(s.secret)
	s.closed = true
}

func (s *SessionReceiverSource) LoadingProgress() SessionLoadingStatus {
	status := s.model.LoadingProgress()
	// Receiver /status observations are included in the completed snapshot;
	// model readiness alone must not advertise that this wrapper has finished.
	if status.Phase == "ready" {
		status.Ready, status.Phase, status.Percent = false, "building_session_view", 99
	}
	return status
}

func (s *SessionReceiverSource) Snapshot(ctx context.Context) (SessionSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return SessionSnapshot{}, errors.New("session_status_source_closed")
	}
	v, err := s.model.Snapshot(ctx)
	if err != nil {
		return v, err
	}
	sessionID := s.model.SessionID()
	if sessionID == "" {
		return v, nil
	}
	if s.cacheSessionID != sessionID || time.Since(s.last) >= 2*time.Second {
		ids := make([]string, 0, len(s.urls))
		for id := range s.urls {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		observations := make([]SessionReceiverObservation, len(ids))
		var workers sync.WaitGroup
		for i, id := range ids {
			workers.Add(1)
			go func(i int, id string) {
				defer workers.Done()
				observations[i] = s.observe(ctx, id, s.urls[id], sessionID)
			}(i, id)
		}
		workers.Wait()
		s.observations = observations
		s.last = time.Now()
		s.cacheSessionID = sessionID
	}
	v.ReceiverStatus = append([]SessionReceiverObservation(nil), s.observations...)
	s.model.mu.Lock()
	v = s.model.redactedSnapshot(v)
	s.model.mu.Unlock()
	return v, nil
}

func (s *SessionReceiverSource) observe(ctx context.Context, id, base, rawSessionID string) SessionReceiverObservation {
	o := SessionReceiverObservation{LaneID: sessionID(id), ObservedAt: time.Now().UTC(), Authentication: "not_provided"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/status?session_id="+url.QueryEscape(rawSessionID), nil)
	if err != nil {
		o.Reason = "status_unavailable"
		return o
	}
	r, err := s.client.Do(req)
	if err != nil {
		o.Reason = "status_unavailable"
		return o
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	var status receiver.SessionStatus
	if err != nil || len(b) > 1<<20 || r.StatusCode != 200 || json.Unmarshal(b, &status) != nil || status.SessionID != rawSessionID || status.TotalChunks < 0 || status.CompletedChunks < 0 || status.CompletedChunks > status.TotalChunks {
		o.Reason = "status_invalid"
		return o
	}
	if len(s.secret) > 0 {
		o.Authentication = "failed"
		if !transfercrypto.VerifyStatusSignature(s.secret, status.AuthFields(), status.Signature) {
			o.Reason = "status_authentication_failed"
			return o
		}
		o.Authentication = "verified"
	}
	o.Available = true
	o.Completed = status.CompletedChunks
	o.Total = status.TotalChunks
	o.FinalVerified = status.FinalFileVerified
	if len(status.ActualFinalFileHash) == 64 && strings.IndexFunc(status.ActualFinalFileHash, func(r rune) bool { return !strings.ContainsRune("0123456789abcdef", r) }) < 0 {
		o.FinalHash = status.ActualFinalFileHash
	}
	return o
}
