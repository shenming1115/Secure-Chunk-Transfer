package transferctl

import (
	"context"
	"errors"
	"sync"
	"time"
)

// SessionLoadingStatus is observation metadata, deliberately separate from the
// successful /api/status DTO. In particular, 100% means a complete snapshot was
// built, not that its chain or MAC is valid: those verdicts remain in Integrity.
type SessionLoadingStatus struct {
	Ready          bool      `json:"ready"`
	Refreshing     bool      `json:"refreshing"`
	Phase          string    `json:"phase"`
	Percent        int       `json:"percent"`
	BytesProcessed int64     `json:"bytes_processed"`
	BytesTotal     int64     `json:"bytes_total"`
	ObservedAt     time.Time `json:"observed_at,omitempty"`
	Generation     uint64    `json:"generation"`
}

type sessionLoadingProgress interface {
	LoadingProgress() SessionLoadingStatus
}

// SessionLoader moves parsing, verification and projection off the HTTP request
// path. There is exactly one worker and at most one in-progress refresh. Readers
// see only the last completed snapshot and its original observation timestamp;
// /api/loading says when that observation is being refreshed. Errors invalidate
// the cache instead of presenting a stale green integrity claim as current.
//
// The underlying model still incrementally parses appended lines and rehashes
// its consumed prefix on every refresh. This is intentionally not an mtime cache:
// same-size, same-mtime tampering must still be detected.
type SessionLoader struct {
	mu         sync.RWMutex
	source     SessionViewSource
	cancel     context.CancelFunc
	done       chan struct{}
	closeOnce  sync.Once
	value      SessionSnapshot
	err        error
	ready      bool
	refreshing bool
	closed     bool
	generation uint64
}

var errSessionLoading = errors.New("session_evidence_loading")

const sessionRefreshInterval = 500 * time.Millisecond

// NewSessionLoader starts the first read immediately, before any browser login.
// Close must precede closing the wrapped source, and joins its worker.
func NewSessionLoader(source SessionViewSource) (*SessionLoader, error) {
	return newSessionLoader(source, sessionRefreshInterval)
}

func newSessionLoader(source SessionViewSource, interval time.Duration) (*SessionLoader, error) {
	if source == nil || interval <= 0 {
		return nil, errors.New("session_loading_source_required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &SessionLoader{source: source, cancel: cancel, done: make(chan struct{}), refreshing: true}
	go l.run(ctx, interval)
	return l, nil
}

func (l *SessionLoader) run(ctx context.Context, interval time.Duration) {
	defer close(l.done)
	for {
		if ctx.Err() != nil {
			return
		}
		l.mu.Lock()
		l.refreshing = true
		l.mu.Unlock()
		value, err := l.source.Snapshot(ctx)
		if ctx.Err() != nil {
			return
		}
		l.mu.Lock()
		l.refreshing = false
		l.err = err
		if err == nil {
			l.value = cloneSessionSnapshot(value)
			l.ready = true
			l.generation++
		} else {
			l.value = SessionSnapshot{}
			l.ready = false
		}
		l.mu.Unlock()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (l *SessionLoader) Snapshot(ctx context.Context) (SessionSnapshot, error) {
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return SessionSnapshot{}, errors.New("session_loading_closed")
	}
	if !l.ready {
		if l.err != nil {
			return SessionSnapshot{}, errors.New("session_evidence_unavailable")
		}
		return SessionSnapshot{}, errSessionLoading
	}
	// Callers receive independent slices, maps and value pointers. They cannot
	// mutate the cached result, even when Receiver observations are appended.
	return cloneSessionSnapshot(l.value), nil
}

// LoadingStatus never waits for the model's parsing mutex. It contains no raw
// errors, filenames, identifiers, URLs, login credential or audit secret.
func (l *SessionLoader) LoadingStatus() SessionLoadingStatus {
	l.mu.RLock()
	ready, refreshing, closed, failed := l.ready, l.refreshing, l.closed, l.err != nil
	observed, generation := l.value.ObservedAt, l.generation
	l.mu.RUnlock()
	status := SessionLoadingStatus{Ready: ready, Refreshing: refreshing, Phase: "verifying_event_chain", ObservedAt: observed, Generation: generation}
	if progress, ok := l.source.(sessionLoadingProgress); ok {
		p := progress.LoadingProgress()
		status.Phase, status.Percent = p.Phase, p.Percent
		status.BytesProcessed, status.BytesTotal = p.BytesProcessed, p.BytesTotal
	}
	if !refreshing && ready {
		status.Phase, status.Percent = "ready", 100
	} else if !refreshing && failed || closed {
		status.Ready, status.Refreshing = false, false
		status.Phase, status.Percent = "unavailable", 0
	} else if status.Phase == "ready" {
		status.Phase, status.Percent = "verifying_event_chain", 0
	}
	if status.Percent < 0 {
		status.Percent = 0
	}
	if status.Percent > 100 {
		status.Percent = 100
	}
	return status
}

func (l *SessionLoader) Close() {
	l.closeOnce.Do(func() {
		l.cancel()
		<-l.done
		l.mu.Lock()
		l.closed, l.ready, l.refreshing = true, false, false
		l.value = SessionSnapshot{}
		l.mu.Unlock()
	})
}

func cloneSessionEvents(values []SessionEvent) []SessionEvent {
	if values == nil {
		return nil
	}
	out := append([]SessionEvent{}, values...)
	for i := range out {
		if values[i].ChunkIndex != nil {
			n := *values[i].ChunkIndex
			out[i].ChunkIndex = &n
		}
	}
	return out
}

func cloneSessionCounter(values map[string]int) map[string]int {
	if values == nil {
		return nil
	}
	out := make(map[string]int, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func cloneSessionFloat(value *float64) *float64 {
	if value == nil {
		return nil
	}
	n := *value
	return &n
}

// Keep nil versus empty collections intact: the HTTP success schema, including
// JSON null/[] distinctions and every recorded count/value, is unchanged.
func cloneSessionSnapshot(value SessionSnapshot) SessionSnapshot {
	out := value
	if value.Lanes != nil {
		out.Lanes = append([]SessionLane{}, value.Lanes...)
	}
	if value.Agents != nil {
		out.Agents = append([]SessionAgent{}, value.Agents...)
	}
	for i, agent := range value.Agents {
		out.Agents[i].SecurityTrust = cloneSessionFloat(agent.SecurityTrust)
		out.Agents[i].OperationalReliability = cloneSessionFloat(agent.OperationalReliability)
		out.Agents[i].Evidence = cloneSessionCounter(agent.Evidence)
		out.Agents[i].Transitions = cloneSessionEvents(agent.Transitions)
		if agent.History != nil {
			out.Agents[i].History = append([]SessionTrustPoint{}, agent.History...)
		}
		for j, point := range agent.History {
			out.Agents[i].History[j].SecurityTrust = cloneSessionFloat(point.SecurityTrust)
			out.Agents[i].History[j].OperationalReliability = cloneSessionFloat(point.OperationalReliability)
		}
	}
	if value.Timeline != nil {
		out.Timeline = append([]SessionBucket{}, value.Timeline...)
	}
	for i, bucket := range value.Timeline {
		out.Timeline[i].Counts = cloneSessionCounter(bucket.Counts)
	}
	out.Events, out.Markers = cloneSessionEvents(value.Events), cloneSessionEvents(value.Markers)
	if value.Attempts != nil {
		out.Attempts = append([]SessionAttempt{}, value.Attempts...)
	}
	for i, attempt := range value.Attempts {
		if attempt.EventSequences != nil {
			out.Attempts[i].EventSequences = append([]int{}, attempt.EventSequences...)
		}
	}
	if value.Diagnostics != nil {
		out.Diagnostics = append([]SessionDiagnostic{}, value.Diagnostics...)
	}
	for i, diagnostic := range value.Diagnostics {
		if diagnostic.LaneIDs != nil {
			out.Diagnostics[i].LaneIDs = append([]string{}, diagnostic.LaneIDs...)
		}
	}
	if value.DiagnosticRules != nil {
		out.DiagnosticRules = append([]SessionDiagnosticRule{}, value.DiagnosticRules...)
	}
	if value.Warnings != nil {
		out.Warnings = append([]string{}, value.Warnings...)
	}
	if value.ReceiverStatus != nil {
		out.ReceiverStatus = append([]SessionReceiverObservation{}, value.ReceiverStatus...)
	}
	if value.FaultEffective != nil {
		v := *value.FaultEffective
		out.FaultEffective = &v
	}
	return out
}
