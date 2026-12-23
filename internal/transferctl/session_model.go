package transferctl

// The session model reads evidence only. It never restores a scheduler State:
// restoration changes leases and trust bookkeeping and is inappropriate here.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

type SessionOptions struct {
	EventsPath, CheckpointDir, ReplayDir, ReceiptPath string
	HostsPath, ReadOnlyPath                           string
	Secret                                            []byte
}

type SessionIntegrity struct {
	ChainStatus    string `json:"chain_status"`
	MACStatus      string `json:"mac_status"`
	FirstBreakLine int    `json:"first_break_line"`
	Lines          int    `json:"lines"`
	Bytes          int64  `json:"bytes"`
	Truncated      bool   `json:"truncated"`
}

type SessionEvent struct {
	Sequence   int       `json:"sequence"`
	Timestamp  time.Time `json:"timestamp"`
	LaneID     string    `json:"lane_id,omitempty"`
	AgentID    string    `json:"agent_id,omitempty"`
	ChunkIndex *int      `json:"chunk_index"`
	Attempt    int       `json:"attempt"`
	Type       string    `json:"type"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	DurationMS int64     `json:"duration_ms"`
	Expired    bool      `json:"expired"`
}

type SessionLane struct {
	ID         string    `json:"id"`
	OS         string    `json:"os,omitempty"`
	OSDetail   string    `json:"os_detail,omitempty"`
	State      string    `json:"state"`
	Reason     string    `json:"reason"`
	Completed  int       `json:"completed"`
	Rejected   int       `json:"rejected"`
	Failed     int       `json:"failed"`
	Pending    int       `json:"pending"`
	Requeue    int       `json:"requeue"`
	Total      int       `json:"total"`
	Verified   bool      `json:"verified"`
	FinalHash  string    `json:"final_hash,omitempty"`
	DurationMS int64     `json:"duration_ms"`
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
	Source     string    `json:"source"`
}

type SessionTrustPoint struct {
	Timestamp              time.Time `json:"timestamp"`
	SecurityTrust          *float64  `json:"security_trust"`
	OperationalReliability *float64  `json:"operational_reliability"`
	Source                 string    `json:"source"`
	Sequence               int       `json:"sequence"`
	State                  string    `json:"state,omitempty"`
}

type SessionAgent struct {
	ID                     string              `json:"id"`
	State                  string              `json:"state"`
	SecurityTrust          *float64            `json:"security_trust"`
	OperationalReliability *float64            `json:"operational_reliability"`
	History                []SessionTrustPoint `json:"history"`
	Transitions            []SessionEvent      `json:"transitions"`
	Evidence               map[string]int      `json:"evidence"`
}

type SessionBucket struct {
	Timestamp time.Time      `json:"timestamp"`
	LaneID    string         `json:"lane_id"`
	Counts    map[string]int `json:"counts"`
}

type SessionAttempt struct {
	LaneID         string    `json:"lane_id"`
	ChunkIndex     int       `json:"chunk_index"`
	Attempt        int       `json:"attempt"`
	AgentID        string    `json:"agent_id"`
	AssignedAt     time.Time `json:"assigned_at"`
	ResultAt       time.Time `json:"result_at"`
	DurationMS     int64     `json:"duration_ms"`
	Status         string    `json:"status"`
	Reason         string    `json:"reason"`
	Expired        bool      `json:"expired"`
	EventSequences []int     `json:"event_sequences"`
}

type SessionDiagnostic struct {
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	LaneIDs  []string `json:"lane_ids"`
	AgentID  string   `json:"agent_id,omitempty"`
	Sequence int      `json:"sequence"`
}

type SessionDiagnosticRule struct {
	Code        string `json:"code"`
	Description string `json:"description"`
}

type SessionSnapshot struct {
	Mode            string                       `json:"mode"`
	SessionID       string                       `json:"session_id"`
	ObservedAt      time.Time                    `json:"observed_at"`
	StartedAt       time.Time                    `json:"started_at"`
	EndedAt         time.Time                    `json:"ended_at"`
	Integrity       SessionIntegrity             `json:"integrity"`
	Verified        int                          `json:"verified"`
	LaneCount       int                          `json:"lane_count"`
	Lanes           []SessionLane                `json:"lanes"`
	Agents          []SessionAgent               `json:"agents"`
	Timeline        []SessionBucket              `json:"timeline"`
	Markers         []SessionEvent               `json:"markers"`
	Events          []SessionEvent               `json:"events"`
	Attempts        []SessionAttempt             `json:"attempts"`
	Diagnostics     []SessionDiagnostic          `json:"diagnostics"`
	DiagnosticRules []SessionDiagnosticRule      `json:"diagnostic_rules"`
	Warnings        []string                     `json:"warnings"`
	ReceiverStatus  []SessionReceiverObservation `json:"receiver_status,omitempty"`
	FaultEffective  *bool                        `json:"fault_effective,omitempty"`
}

type sessionRawEvent struct {
	event metrics.Event
	line  int
}

type SessionModel struct {
	mu                   sync.Mutex
	opts                 SessionOptions
	closed               bool
	fileInfo             os.FileInfo
	offset               int64
	bytesRead            int64
	pending              []byte
	events               []sessionRawEvent
	lines                int
	totalLines           int
	prefix               hash.Hash
	previous             string
	firstBad             int
	macBad               bool
	limited              bool
	gap                  bool
	warnings             []string
	newGeneration        bool
	awaitReplayDelimiter bool
	waitingEvents        bool
	loading              atomic.Pointer[SessionLoadingStatus]
	redactionKey         [sha256.Size]byte
	redactionValue       SessionSnapshot
	redactionValid       bool
	redactionHits        uint64
	redactionBuilds      uint64
}

func NewSessionModel(o SessionOptions) (*SessionModel, error) {
	if o.ReplayDir != "" {
		if o.EventsPath != "" {
			return nil, errors.New("session_sources_conflict")
		}
		root, err := filepath.Abs(o.ReplayDir)
		if err != nil || !sessionDirectory(root) {
			return nil, errors.New("session_replay_unavailable")
		}
		o.ReplayDir = root
		o.EventsPath = filepath.Join(root, "events.jsonl")
		if o.CheckpointDir == "" {
			o.CheckpointDir = root
		}
	}
	if o.EventsPath == "" {
		return nil, errors.New("session_events_required")
	}
	path, err := filepath.Abs(o.EventsPath)
	if err != nil {
		return nil, errors.New("session_events_unavailable")
	}
	o.EventsPath = path
	if o.CheckpointDir != "" {
		o.CheckpointDir, err = filepath.Abs(o.CheckpointDir)
		if err != nil || !sessionDirectory(o.CheckpointDir) {
			return nil, errors.New("session_checkpoints_unavailable")
		}
	}
	o.Secret = append([]byte(nil), o.Secret...)
	return &SessionModel{opts: o, prefix: sha256.New()}, nil
}

func sessionDirectory(path string) bool {
	i, err := os.Lstat(path)
	return err == nil && i.IsDir() && i.Mode()&os.ModeSymlink == 0
}

func (m *SessionModel) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for i := range m.opts.Secret {
		m.opts.Secret[i] = 0
	}
	m.opts.Secret = nil
	m.pending = nil
	m.events = nil
	m.clearRedactionCache()
}

// SessionID is used only to bind a read-only Receiver /status request. HTTP
// presentation must continue using the redacted SessionSnapshot.SessionID.
func (m *SessionModel) SessionID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rawSessionID()
}

func (m *SessionModel) warn(code string) {
	for _, prior := range m.warnings {
		if prior == code {
			return
		}
	}
	m.warnings = append(m.warnings, code)
}

func (m *SessionModel) broken(line int) {
	if m.firstBad == 0 {
		m.firstBad = line
	}
}

func (m *SessionModel) consume(line []byte) {
	m.lines++
	m.totalLines++
	e, err := decodeReplayEvent(line)
	if err != nil || e.Timestamp.IsZero() {
		m.broken(m.lines)
		m.warn("event_decode_failed")
		return
	}
	if m.newGeneration && len(m.events) > 0 && e.Type == "multi_receiver_session" && e.SessionID != m.rawSessionID() && e.PreviousHash == "" {
		m.events = nil
		m.lines = 1
		m.previous = ""
		m.firstBad = 0
		m.macBad = false
		m.gap = true
		m.warn("event_file_new_session_prior_projection_reset")
	}
	m.newGeneration = false
	if e.PreviousHash != m.previous || e.EventHash == "" || metrics.ComputeEventHash(e) != e.EventHash {
		m.broken(m.lines)
	}
	if len(m.opts.Secret) > 0 && !metrics.VerifyEventMAC(e, m.opts.Secret) {
		m.macBad = true
	}
	m.previous = e.EventHash
	if e.SessionID != "" && m.rawSessionID() != "" && e.SessionID != m.rawSessionID() {
		m.broken(m.lines)
		m.warn("event_session_identity_mismatch_excluded")
		return
	}
	m.events = append(m.events, sessionRawEvent{e, m.lines})
}

// Incremental reading is bounded across generations, rather than resetting the
// budget every poll. Rotation can continue a hash chain; lost/truncated history
// is explicitly incomplete and can never become a verified whole-session log.
func (m *SessionModel) tail(ctx context.Context) error {
	m.loading.Store(&SessionLoadingStatus{Phase: "verifying_event_chain"})
	if m.limited {
		return nil
	}
	i, err := os.Lstat(m.opts.EventsPath)
	if os.IsNotExist(err) && m.opts.ReplayDir == "" {
		m.waitingEvents = true
		if m.fileInfo != nil || len(m.events) > 0 {
			m.gap = true
			m.warn("event_file_missing_history_incomplete")
		}
		return nil
	}
	if err != nil || !i.Mode().IsRegular() || i.Mode()&os.ModeSymlink != 0 {
		return errors.New("session_events_unavailable")
	}
	m.waitingEvents = false
	m.setLoadingProgress("verifying_event_chain", 0, i.Size())
	if m.fileInfo != nil && !os.SameFile(m.fileInfo, i) {
		if len(m.pending) > 0 {
			m.gap = true
			m.warn("rotation_discarded_partial_line")
		}
		m.pending = nil
		m.awaitReplayDelimiter = false
		m.offset = 0
		m.prefix.Reset()
		m.newGeneration = true
		m.warn("event_file_rotated")
	} else if m.fileInfo != nil && i.Size() < m.offset {
		m.pending = nil
		m.awaitReplayDelimiter = false
		m.offset = 0
		m.prefix.Reset()
		m.newGeneration = true
		m.events = nil
		m.lines = 0
		m.previous = ""
		m.firstBad = 0
		m.macBad = false
		m.gap = true
		m.warn("event_file_truncated")
		// Rescan the current generation without double-counting its old prefix;
		// the missing prior history is permanently labelled incomplete.
	}
	m.fileInfo = i
	f, err := storageutil.OpenShared(m.opts.EventsPath)
	if err != nil {
		return errors.New("session_events_unavailable")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(i, opened) {
		return errors.New("session_events_changed_during_open")
	}
	// Tail parsing is incremental. A bounded hash of the already consumed
	// prefix also detects edits to old lines, even if size/mtime was preserved;
	// an append-only assumption must never leave a tampered log badge green.
	if m.offset > 0 {
		check := sha256.New()
		if _, err = io.CopyN(check, sessionContextReader{ctx, f}, m.offset); err != nil {
			return errors.New("session_events_changed_during_read")
		}
		if !bytes.Equal(check.Sum(nil), m.prefix.Sum(nil)) {
			m.gap = true
			m.warn("event_history_modified_rescanned")
			m.offset = 0
			m.pending = nil
			m.awaitReplayDelimiter = false
			m.events = nil
			m.lines = 0
			m.previous = ""
			m.firstBad = 0
			m.macBad = false
			m.prefix.Reset()
			m.newGeneration = true
		}
	}
	if _, err = f.Seek(m.offset, io.SeekStart); err != nil {
		return errors.New("session_events_unavailable")
	}
	buffer := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			return errors.New("session_read_cancelled")
		}
		remaining := int64(maxReplayBytes) - m.bytesRead
		if remaining == 0 {
			var extra [1]byte
			if n, _ := f.Read(extra[:]); n > 0 {
				m.limited = true
				m.warn("event_byte_limit_32_mib")
			}
			break
		}
		read := int64(len(buffer))
		if remaining < read {
			read = remaining
		}
		n, readErr := f.Read(buffer[:read])
		m.offset += int64(n)
		m.bytesRead += int64(n)
		_, _ = m.prefix.Write(buffer[:n])
		m.pending = append(m.pending, buffer[:n]...)
		if m.awaitReplayDelimiter && len(m.pending) > 0 {
			if end := bytes.IndexByte(m.pending, '\n'); end >= 0 && len(bytes.TrimSpace(m.pending[:end])) == 0 {
				m.pending = m.pending[end+1:]
				m.awaitReplayDelimiter = false
			} else if len(bytes.TrimSpace(m.pending)) > 0 {
				m.awaitReplayDelimiter = false
				m.broken(m.lines + 1)
				m.warn("replay_append_missing_line_separator")
			}
		}
		for {
			if ctx.Err() != nil {
				return errors.New("session_read_cancelled")
			}
			end := bytes.IndexByte(m.pending, '\n')
			if end < 0 {
				break
			}
			if end > 8<<20 {
				m.limited = true
				m.warn("event_single_line_limit_8_mib")
				return nil
			}
			if m.totalLines == maxReplayLines {
				m.limited = true
				m.warn("event_line_limit_20000")
				return nil
			}
			m.consume(bytes.TrimSuffix(m.pending[:end], []byte{'\r'}))
			m.pending = m.pending[end+1:]
		}
		if len(m.pending) > 8<<20 {
			m.limited = true
			m.warn("event_single_line_limit_8_mib")
			return nil
		}
		if readErr == io.EOF || n == 0 {
			m.setLoadingProgress("verifying_event_chain", m.offset, i.Size())
			break
		}
		if readErr != nil {
			return errors.New("session_event_read_failed")
		}
		m.setLoadingProgress("verifying_event_chain", m.offset, i.Size())
	}
	if m.opts.ReplayDir != "" && len(m.pending) > 0 {
		// A complete final JSON value is valid JSONL without the optional LF.
		if json.Valid(m.pending) && m.totalLines < maxReplayLines {
			m.consume(m.pending)
			m.pending = nil
			m.awaitReplayDelimiter = true
		}
	}
	return nil
}

func (m *SessionModel) Snapshot(ctx context.Context) (value SessionSnapshot, resultErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	defer func() {
		if resultErr != nil {
			m.clearRedactionCache()
		}
	}()
	if m.closed {
		return SessionSnapshot{}, errors.New("session_closed")
	}
	if err := m.tail(ctx); err != nil {
		return SessionSnapshot{}, err
	}
	m.loading.Store(&SessionLoadingStatus{Phase: "building_session_view", Percent: 85, BytesProcessed: m.offset, BytesTotal: m.offset})
	s, err := m.project(ctx)
	if err != nil {
		return SessionSnapshot{}, err
	}
	m.publicManifest(&s)
	m.checkpoints(ctx, &s)
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	m.receipts(&s)
	m.hostMetadata(&s)
	s.Diagnostics = sessionDiagnose(s)
	s.DiagnosticRules = sessionDiagnosticRules()
	s.LaneCount = len(s.Lanes)
	for _, lane := range s.Lanes {
		if lane.Verified {
			s.Verified++
		}
	}
	m.loading.Store(&SessionLoadingStatus{Phase: "building_session_view", Percent: 95, BytesProcessed: m.offset, BytesTotal: m.offset})
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	s, err = m.cachedRedactedSnapshot(ctx, s)
	if err != nil {
		return SessionSnapshot{}, err
	}
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	m.loading.Store(&SessionLoadingStatus{Ready: true, Phase: "ready", Percent: 100, BytesProcessed: m.offset, BytesTotal: m.offset})
	return s, nil
}

func (m *SessionModel) clearRedactionCache() {
	m.redactionValid = false
	m.redactionKey = [sha256.Size]byte{}
	m.redactionValue = SessionSnapshot{}
}

func sessionLaneDuration(lane SessionLane, observedAt time.Time) int64 {
	if lane.StartedAt.IsZero() {
		return 0
	}
	end := observedAt
	if !lane.EndedAt.IsZero() {
		end = lane.EndedAt
	}
	return end.Sub(lane.StartedAt).Milliseconds()
}

// Only the two fields derived from the sampling clock are excluded from this
// content key. All evidence has already passed the existing tail, checkpoint,
// receipt and metadata readers in this same Snapshot invocation. The cache
// neither reopens inputs nor replaces any of their integrity/MAC checks.
func (m *SessionModel) cachedRedactedSnapshot(ctx context.Context, value SessionSnapshot) (result SessionSnapshot, resultErr error) {
	defer func() {
		if resultErr != nil {
			m.clearRedactionCache()
		}
	}()
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	clockJSON, clockErr := json.Marshal(value.ObservedAt)
	var clockText string
	clockDecoded := json.Unmarshal(clockJSON, &clockText)
	cleanText := func(value string) any {
		return scrubSessionCredential(scrubSessionCredential(value, sessionID(string(m.opts.Secret))), string(m.opts.Secret))
	}
	cacheable := clockErr == nil && clockDecoded == nil && cleanText(clockText) == clockText
	for _, field := range []string{"observed_at", "lanes", "duration_ms"} {
		cacheable = cacheable && cleanText(field) == field
	}
	keyValue := value
	keyValue.ObservedAt = time.Time{}
	if value.Lanes != nil {
		keyValue.Lanes = append([]SessionLane{}, value.Lanes...)
	}
	for i, lane := range value.Lanes {
		// Protect against future non-clock meanings being added to this field.
		cacheable = cacheable && lane.DurationMS == sessionLaneDuration(lane, value.ObservedAt)
		keyValue.Lanes[i].DurationMS = 0
	}
	keyJSON, keyErr := json.Marshal(keyValue)
	key := sha256.Sum256(keyJSON)
	clear(keyJSON) // Keep a hash only, never an additional raw evidence cache.
	cacheable = cacheable && keyErr == nil
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	if cacheable && m.redactionValid && key == m.redactionKey {
		clean := cloneSessionSnapshot(m.redactionValue)
		clean.ObservedAt = value.ObservedAt
		for i, lane := range value.Lanes {
			clean.Lanes[i].DurationMS = sessionLaneDuration(lane, value.ObservedAt)
		}
		if ctx.Err() != nil {
			return SessionSnapshot{}, errors.New("session_read_cancelled")
		}
		m.redactionHits++
		return clean, nil
	}
	m.redactionBuilds++
	clean, complete := m.redactedSnapshotChecked(value)
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	// The pre-existing redactor returns a partial typed value on a decoding
	// error. Preserve that result, but never cache it or restore a scrubbed time.
	complete = complete && clean.ObservedAt.Equal(value.ObservedAt) && len(clean.Lanes) == len(value.Lanes)
	if complete {
		for i, lane := range clean.Lanes {
			complete = complete && lane.DurationMS == value.Lanes[i].DurationMS
		}
	}
	if cacheable && complete {
		m.redactionKey = key
		m.redactionValue = cloneSessionSnapshot(clean)
		m.redactionValid = true
	} else {
		m.clearRedactionCache()
	}
	return clean, nil
}

type sessionContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r sessionContextReader) Read(value []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(value)
}

func (m *SessionModel) setLoadingProgress(phase string, processed, total int64) {
	percent := 0
	if total > 0 {
		percent = int(80 * processed / total)
		if percent > 80 {
			percent = 80
		}
	}
	m.loading.Store(&SessionLoadingStatus{Phase: phase, Percent: percent, BytesProcessed: processed, BytesTotal: total})
}

// LoadingProgress is lock-free so an HTTP progress request never queues behind
// event verification, checkpoint decoding or projection/redaction.
func (m *SessionModel) LoadingProgress() SessionLoadingStatus {
	if status := m.loading.Load(); status != nil {
		return *status
	}
	return SessionLoadingStatus{Phase: "verifying_event_chain"}
}

func (m *SessionModel) redactedSnapshot(s SessionSnapshot) SessionSnapshot {
	clean, _ := m.redactedSnapshotChecked(s)
	return clean
}

func (m *SessionModel) redactedSnapshotChecked(s SessionSnapshot) (SessionSnapshot, bool) {
	// Reuse the existing recursive credential-key redactor, then scrub the
	// explicitly supplied audit secret if a hostile public string repeats it.
	data, marshalErr := json.Marshal(s)
	var public map[string]any
	decodeErr := json.Unmarshal(data, &public)
	public = RedactMap(public)
	// Generic credential-key redaction intentionally removes fields named
	// "signature" or "token". Here, however, the typed maps contain only
	// nonnegative counters keyed by already allowlisted public reason codes.
	// Restore those counters, never arbitrary maps or credential values, before
	// the known-secret scrub (which still also covers their keys).
	if agents, ok := public["agents"].([]any); ok {
		for i, item := range agents {
			if i >= len(s.Agents) {
				break
			}
			if agent, ok := item.(map[string]any); ok {
				counts := map[string]any{}
				for code, count := range s.Agents[i].Evidence {
					if sessionCode(code) == code && count >= 0 {
						counts[code] = count
					}
				}
				agent["evidence"] = counts
			}
		}
	}
	if timeline, ok := public["timeline"].([]any); ok {
		for i, item := range timeline {
			if i >= len(s.Timeline) {
				break
			}
			if bucket, ok := item.(map[string]any); ok {
				counts := map[string]any{}
				for code, count := range s.Timeline[i].Counts {
					known := code == "completed" || code == "rejected" || code == "failed" || code == "timeout" || code == "stale" || code == "unrouted"
					if prefix, reason, ok := strings.Cut(code, ":"); ok && (prefix == "failed" || prefix == "rejected") && reason != "" && sessionCode(reason) == reason {
						known = true
					}
					if known && count >= 0 {
						counts[code] = count
					}
				}
				bucket["counts"] = counts
			}
		}
	}
	publicValue := scrubSessionCredential(public, sessionID(string(m.opts.Secret)))
	data, encodeErr := json.Marshal(scrubSessionCredential(publicValue, string(m.opts.Secret)))
	var clean SessionSnapshot
	cleanErr := json.Unmarshal(data, &clean)
	return clean, marshalErr == nil && decodeErr == nil && encodeErr == nil && cleanErr == nil
}

func sessionCode(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 96 {
		return "unknown"
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return "unknown"
		}
	}
	return safeReason(s)
}

// A missing reason remains missing; a bare result status is a valid counter.
func sessionResultCountCode(status, reason string) string {
	if reason == "" {
		return status
	}
	return status + ":" + reason
}

// Trust transitions use a structured prefix in the signed top-level reason.
// Accept only the prefixes emitted by the scheduler and one public code after
// the colon; arbitrary paths, text, and additional separators stay redacted.
func sessionReason(s string) string {
	if prefix, code, ok := strings.Cut(s, ":"); ok {
		switch prefix {
		case "security_evidence", "operational_evidence", "security_failure_during_probation":
			if code != "" && sessionCode(code) == code && len(s) <= 128 {
				return prefix + ":" + code
			}
		}
		return "unknown"
	}
	return sessionCode(s)
}

func sessionID(s string) string {
	if s == "" {
		return ""
	}
	// Apply the existing identifier allowlist before ShortID: applying it after
	// ShortID would replace the intentional ellipsis with the word unknown.
	value := safeIdentifier(s)
	sum := sha256.Sum256([]byte(s))
	if value == "unknown" {
		return "redacted-" + hex.EncodeToString(sum[:16])
	}
	if len(value) <= 16 {
		return safeReason(value)
	}
	return safeReason(ShortID(value) + "-" + hex.EncodeToString(sum[:16]))
}

func metricString(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func sessionNumber(m map[string]any, key string) *float64 {
	f, ok := m[key].(float64)
	if !ok || f < 0 || f > 1 {
		return nil
	}
	return finiteMetric(f, true)
}

func sessionEventProjection(raw sessionRawEvent) SessionEvent {
	e := raw.event
	v := SessionEvent{Sequence: raw.line, Timestamp: e.Timestamp, LaneID: sessionID(metricString(e.Metrics, "receiver_id")), AgentID: sessionID(e.AgentID), Attempt: e.Attempt, Type: sessionCode(e.Type), Status: sessionCode(e.Status), Reason: sessionReason(e.Reason), DurationMS: e.DurationMS}
	switch e.Type {
	case "assignment", "result", "timeout", "unrouted_result", "agent_identity_rejection", "capability_rejection", "scheduler_wait":
		index := e.ChunkIndex
		v.ChunkIndex = &index
	}
	v.Expired = e.Type == "timeout" || e.Status == "stale" || strings.Contains(e.Reason, "stale") || strings.Contains(e.Reason, "late_result")
	return v
}

func (m *SessionModel) project(ctx context.Context) (SessionSnapshot, error) {
	if ctx.Err() != nil {
		return SessionSnapshot{}, errors.New("session_read_cancelled")
	}
	s := SessionSnapshot{Mode: "live", ObservedAt: time.Now().UTC(), Lanes: []SessionLane{}, Agents: []SessionAgent{}, Timeline: []SessionBucket{}, Markers: []SessionEvent{}, Events: []SessionEvent{}, Attempts: []SessionAttempt{}, Diagnostics: []SessionDiagnostic{}, Warnings: append([]string{}, m.warnings...)}
	if m.waitingEvents {
		s.Warnings = appendSessionWarning(s.Warnings, "events_not_created_yet")
	}
	if m.opts.ReplayDir != "" {
		s.Mode = "replay"
	}
	s.Integrity = SessionIntegrity{ChainStatus: "verified", MACStatus: "not_provided", FirstBreakLine: m.firstBad, Lines: m.lines, Bytes: m.bytesRead, Truncated: m.limited || m.gap}
	if m.lines == 0 {
		s.Integrity.ChainStatus = "empty"
	} else if m.firstBad > 0 {
		s.Integrity.ChainStatus = "broken"
	} else if m.gap || m.limited || len(m.pending) > 0 {
		s.Integrity.ChainStatus = "incomplete"
	}
	if len(m.opts.Secret) > 0 {
		s.Integrity.MACStatus = "verified"
		if m.lines == 0 {
			s.Integrity.MACStatus = "unavailable"
		} else if m.macBad {
			s.Integrity.MACStatus = "failed"
		} else if s.Integrity.ChainStatus != "verified" {
			s.Integrity.MACStatus = "unavailable"
		}
	}
	if len(m.pending) > 0 {
		s.Warnings = append(s.Warnings, "partial_event_line_pending")
	}
	lanes := map[string]*SessionLane{}
	agents := map[string]*SessionAgent{}
	chunks := map[string]map[int]string{}
	attempts := map[string]*SessionAttempt{}
	buckets := map[string]*SessionBucket{}
	sharedNetworkDegraded := false
	getLane := func(id string) *SessionLane {
		if id == "" {
			return nil
		}
		if lanes[id] == nil {
			if len(lanes) >= maxReplayRuns {
				s.Warnings = appendSessionWarning(s.Warnings, "observed_lane_limit_32")
				return nil
			}
			lanes[id] = &SessionLane{ID: id, State: "active", Source: "events"}
			chunks[id] = map[int]string{}
		}
		return lanes[id]
	}
	getAgent := func(id string) *SessionAgent {
		if id == "" {
			return nil
		}
		if agents[id] == nil {
			if len(agents) >= maxConsoleCandidates {
				s.Warnings = appendSessionWarning(s.Warnings, "observed_agent_limit_256")
				return nil
			}
			agents[id] = &SessionAgent{ID: id, State: "unknown", History: []SessionTrustPoint{}, Transitions: []SessionEvent{}, Evidence: map[string]int{}}
		}
		return agents[id]
	}
	trust := func(id string, values map[string]any, v SessionEvent, source string) {
		a := getAgent(sessionID(id))
		if a == nil {
			return
		}
		p := SessionTrustPoint{Timestamp: v.Timestamp, SecurityTrust: sessionNumber(values, "security_trust"), OperationalReliability: sessionNumber(values, "operational_reliability"), Source: source, Sequence: v.Sequence, State: sessionCode(metricString(values, "state"))}
		if p.State == "" && (source == "trust_snapshot" || source == "state_transition") && (v.Type == "agent_trust_snapshot" || v.Type == "agent_state_transition" || v.Type == "quarantine") {
			p.State = sessionCode(v.Status)
		}
		if p.SecurityTrust == nil || p.OperationalReliability == nil {
			return
		}
		if len(a.History) < maxReplayLines {
			a.History = append(a.History, p)
		} else {
			s.Warnings = appendSessionWarning(s.Warnings, "agent_trust_point_limit_20000")
		}
		a.SecurityTrust, a.OperationalReliability = p.SecurityTrust, p.OperationalReliability
		if state := sessionCode(metricString(values, "state")); state != "" {
			a.State = state
		}
	}
	for index, raw := range m.events {
		if index%64 == 0 && ctx.Err() != nil {
			return SessionSnapshot{}, errors.New("session_read_cancelled")
		}
		e := raw.event
		v := sessionEventProjection(raw)
		if s.StartedAt.IsZero() || v.Timestamp.Before(s.StartedAt) {
			s.StartedAt = v.Timestamp
		}
		if s.SessionID == "" {
			s.SessionID = sessionID(e.SessionID)
		}
		if e.Type == "multi_receiver_session" {
			if ids, ok := e.Metrics["receivers"].([]any); ok {
				for _, id := range ids {
					if text, ok := id.(string); ok {
						getLane(sessionID(text))
					}
				}
			}
		}
		lane := getLane(v.LaneID)
		a := getAgent(v.AgentID)
		if lane != nil && lane.StartedAt.IsZero() {
			lane.StartedAt = v.Timestamp
		}
		countKey := ""
		switch e.Type {
		case "assignment":
			if lane != nil {
				if _, ok := chunks[v.LaneID][e.ChunkIndex]; !ok {
					chunks[v.LaneID][e.ChunkIndex] = "pending"
				}
				if e.Attempt > 1 {
					lane.Requeue++
				}
			}
			if decision, ok := e.Metrics["decision"].(map[string]any); ok {
				trust(e.AgentID, decision, v, "assignment_decision")
			}
			if trace, ok := e.Metrics["causal_trace"].(map[string]any); ok {
				if candidates, ok := trace["candidates"].([]any); ok {
					for _, candidate := range candidates {
						if values, ok := candidate.(map[string]any); ok {
							trust(metricString(values, "agent_id"), values, v, "decision_candidate")
						}
					}
				}
				degraded, _ := trace["shared_network_degraded"].(bool)
				if degraded && !sharedNetworkDegraded {
					marker := v
					marker.Type = "shared_network_degraded"
					s.Markers = append(s.Markers, marker)
				}
				sharedNetworkDegraded = degraded
			}
		case "result":
			if lane != nil {
				switch e.Status {
				case "completed":
					chunks[v.LaneID][e.ChunkIndex] = "completed"
					countKey = "completed"
				case "rejected":
					lane.Rejected++
					countKey = sessionResultCountCode("rejected", v.Reason)
				case "failed":
					countKey = sessionResultCountCode("failed", v.Reason)
				case "stale":
					countKey = "stale"
				default:
					if v.Expired {
						countKey = "stale"
					}
				}
			}
			if a != nil && e.Status != "completed" {
				key := v.Reason
				if key == "" {
					key = v.Status
				}
				a.Evidence[key]++
			}
		case "timeout":
			countKey = "timeout"
			if a != nil {
				a.Evidence["timeout"]++
			}
		case "unrouted_result":
			countKey = "unrouted"
		case "agent_state_transition", "quarantine":
			if a != nil {
				a.State = v.Status
				a.Transitions = append(a.Transitions, v)
				trust(e.AgentID, e.Metrics, v, "state_transition")
			}
			s.Markers = append(s.Markers, v)
		case "agent_trust_snapshot":
			trust(e.AgentID, e.Metrics, v, "trust_snapshot")
			if a != nil && v.Status != "" {
				a.State = v.Status
			}
		case "receiver_lane_final":
			if lane != nil {
				lane.State, lane.Reason, lane.EndedAt = v.Status, v.Reason, v.Timestamp
				lane.Verified = e.Status == "verified"
				lane.FinalHash = sessionDigest(metricString(e.Metrics, "blake3"))
			}
			s.Markers = append(s.Markers, v)
		case "receiver_lane_paused", "receiver_lane_resumed":
			if lane != nil {
				lane.State = map[bool]string{true: "paused", false: "active"}[e.Type == "receiver_lane_paused"]
			}
			s.Markers = append(s.Markers, v)
		case "multi_receiver_final":
			s.EndedAt = v.Timestamp
		}
		if countKey != "" {
			second := v.Timestamp.Truncate(time.Second)
			key := v.LaneID + "/" + second.Format(time.RFC3339)
			if buckets[key] == nil {
				buckets[key] = &SessionBucket{Timestamp: second, LaneID: v.LaneID, Counts: map[string]int{}}
			}
			buckets[key].Counts[countKey]++
		}
		if v.ChunkIndex != nil && (e.Type == "assignment" || e.Type == "result" || e.Type == "timeout" || e.Type == "unrouted_result") {
			key := v.LaneID + "/" + strconv.Itoa(e.ChunkIndex) + "/" + strconv.Itoa(e.Attempt)
			item := attempts[key]
			if item == nil {
				item = &SessionAttempt{LaneID: v.LaneID, ChunkIndex: e.ChunkIndex, Attempt: e.Attempt, EventSequences: []int{}}
				attempts[key] = item
			}
			item.EventSequences = append(item.EventSequences, v.Sequence)
			if e.Type == "assignment" {
				item.AssignedAt, item.AgentID = v.Timestamp, v.AgentID
				item.Status = "assigned"
			} else {
				item.ResultAt, item.Status, item.Reason, item.DurationMS = v.Timestamp, v.Status, v.Reason, v.DurationMS
				item.Expired = item.Expired || v.Expired
				if item.AgentID == "" {
					item.AgentID = v.AgentID
				}
			}
		}
		s.Events = append(s.Events, v)
	}
	for id, lane := range lanes {
		lane.Total = len(chunks[id])
		for _, status := range chunks[id] {
			if status == "completed" {
				lane.Completed++
			}
		}
		lane.Pending = lane.Total - lane.Completed
		if lane.State == "failed" {
			lane.Failed, lane.Pending = lane.Pending, 0
		}
		lane.DurationMS = sessionLaneDuration(*lane, s.ObservedAt)
		s.Lanes = append(s.Lanes, *lane)
	}
	for _, a := range agents {
		s.Agents = append(s.Agents, *a)
	}
	for _, b := range buckets {
		s.Timeline = append(s.Timeline, *b)
	}
	for _, a := range attempts {
		s.Attempts = append(s.Attempts, *a)
	}
	sort.Slice(s.Lanes, func(i, j int) bool { return s.Lanes[i].ID < s.Lanes[j].ID })
	sort.Slice(s.Agents, func(i, j int) bool { return s.Agents[i].ID < s.Agents[j].ID })
	sort.Slice(s.Timeline, func(i, j int) bool {
		if s.Timeline[i].Timestamp.Equal(s.Timeline[j].Timestamp) {
			return s.Timeline[i].LaneID < s.Timeline[j].LaneID
		}
		return s.Timeline[i].Timestamp.Before(s.Timeline[j].Timestamp)
	})
	sort.Slice(s.Attempts, func(i, j int) bool {
		a, b := s.Attempts[i], s.Attempts[j]
		if a.ChunkIndex != b.ChunkIndex {
			return a.ChunkIndex < b.ChunkIndex
		}
		if a.LaneID != b.LaneID {
			return a.LaneID < b.LaneID
		}
		return a.Attempt < b.Attempt
	})
	s.Warnings = append(s.Warnings, "trust_history_contains_exact_observations_only_no_interpolation")
	return s, nil
}

func appendSessionWarning(warnings []string, warning string) []string {
	for _, prior := range warnings {
		if prior == warning {
			return warnings
		}
	}
	return append(warnings, warning)
}

func sessionDigest(value string) string {
	if len(value) != 64 {
		return ""
	}
	for _, r := range value {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return ""
		}
	}
	return value
}

func sessionReadPublic(path string, limit int64) ([]byte, error) {
	i, err := os.Lstat(path)
	if err != nil || !i.Mode().IsRegular() || i.Mode()&os.ModeSymlink != 0 || i.Size() > limit {
		return nil, errors.New("session_public_artifact_unavailable")
	}
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return nil, errors.New("session_public_artifact_unavailable")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(i, opened) {
		return nil, errors.New("session_public_artifact_changed_during_open")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("session_public_artifact_limit")
	}
	return data, nil
}

func (m *SessionModel) rawSessionID() string {
	for _, event := range m.events {
		if event.event.SessionID != "" {
			return event.event.SessionID
		}
	}
	return ""
}

// Only these public manifest header values are projected. The manifest is not
// used to authorize anything and its unsigned observation is labelled.
func (m *SessionModel) publicManifest(s *SessionSnapshot) {
	root := m.opts.ReplayDir
	if root == "" {
		root = filepath.Dir(m.opts.EventsPath)
	}
	for _, name := range []string{"manifest.public.json", "manifest.json"} {
		data, err := sessionReadPublic(filepath.Join(root, name), maxReplayBytes)
		if err != nil {
			continue
		}
		var manifest struct {
			SessionID   string `json:"session_id"`
			TotalChunks int    `json:"total_chunks"`
		}
		if json.Unmarshal(data, &manifest) != nil || manifest.SessionID != m.rawSessionID() || manifest.TotalChunks < 1 || manifest.TotalChunks > 1<<20 {
			s.Warnings = append(s.Warnings, "manifest_header_identity_or_decode_failed")
			return
		}
		for i := range s.Lanes {
			lane := &s.Lanes[i]
			if manifest.TotalChunks > lane.Total {
				missing := manifest.TotalChunks - lane.Total
				if lane.State == "failed" {
					lane.Failed += missing
				} else {
					lane.Pending += missing
				}
				lane.Total = manifest.TotalChunks
			}
		}
		s.Warnings = append(s.Warnings, "manifest_header_is_observational_not_reauthenticated")
		return
	}
}

// Checkpoint state is a current observation, never an invented history. MACs
// use the existing verifier; missing keys are labelled rather than bypassed.
func (m *SessionModel) checkpoints(ctx context.Context, s *SessionSnapshot) {
	if m.opts.CheckpointDir == "" {
		return
	}
	dir, err := os.Open(m.opts.CheckpointDir)
	if err != nil {
		s.Warnings = append(s.Warnings, "checkpoint_directory_unavailable")
		return
	}
	defer dir.Close()
	entries, err := dir.ReadDir(257)
	if err != nil && err != io.EOF || len(entries) > 256 {
		s.Warnings = append(s.Warnings, "checkpoint_directory_limit")
		return
	}
	count := 0
	remaining := int64(maxReplayBytes)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		const prefix = "coordinator-checkpoint.json."
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		id := sessionID(strings.TrimPrefix(entry.Name(), prefix))
		if id == "" || id == "unknown" {
			continue
		}
		count++
		if count > maxReplayRuns {
			s.Warnings = append(s.Warnings, "checkpoint_lane_limit")
			break
		}
		if remaining == 0 {
			s.Warnings = appendSessionWarning(s.Warnings, "checkpoint_total_byte_limit_32_mib")
			break
		}
		data, err := sessionReadPublic(filepath.Join(m.opts.CheckpointDir, entry.Name()), remaining)
		if err != nil {
			s.Warnings = append(s.Warnings, "checkpoint_artifact_unavailable")
			continue
		}
		remaining -= int64(len(data))
		if len(m.opts.Secret) > 0 && scheduler.VerifyCheckpointMAC(data, m.opts.Secret) != nil {
			s.Warnings = append(s.Warnings, "checkpoint_mac_failed")
			continue
		}
		var cp struct {
			SessionID string    `json:"session_id"`
			SavedAt   time.Time `json:"saved_at"`
			Lifecycle string    `json:"lifecycle"`
			State     struct {
				Chunks map[string]struct {
					State      string
					LastReason string
					LastError  string
				}
				Agents map[string]struct {
					SecurityTrust          *float64
					OperationalReliability *float64
					AgentState             string
				}
				Requeues          int
				FinalFileVerified bool
			} `json:"state"`
		}
		if json.Unmarshal(data, &cp) != nil || cp.SessionID == "" || cp.SessionID != m.rawSessionID() || cp.State.Chunks == nil {
			s.Warnings = append(s.Warnings, "checkpoint_identity_or_decode_failed")
			continue
		}
		index := -1
		for i := range s.Lanes {
			if s.Lanes[i].ID == id {
				index = i
				break
			}
		}
		if index == -1 {
			if len(s.Lanes) >= maxReplayRuns {
				s.Warnings = appendSessionWarning(s.Warnings, "checkpoint_and_event_lane_limit_32")
				continue
			}
			s.Lanes = append(s.Lanes, SessionLane{ID: id, State: "active"})
			index = len(s.Lanes) - 1
		}
		lane := &s.Lanes[index]
		completed, failed, pending := 0, 0, 0
		for _, chunk := range cp.State.Chunks {
			switch chunk.State {
			case "completed":
				completed++
			case "failed":
				failed++
			default:
				pending++
			}
		}
		if !lane.EndedAt.IsZero() && (cp.SavedAt.IsZero() || cp.SavedAt.Before(lane.EndedAt)) {
			s.Warnings = appendSessionWarning(s.Warnings, "checkpoint_older_than_lane_terminal_counts_not_applied")
		} else if lane.Verified && (completed != len(cp.State.Chunks) || failed > 0) {
			s.Warnings = appendSessionWarning(s.Warnings, "checkpoint_conflicts_with_lane_terminal_counts_not_applied")
		} else {
			lane.Completed, lane.Failed, lane.Pending, lane.Total = completed, failed, pending, len(cp.State.Chunks)
			lane.Requeue = cp.State.Requeues
			lane.Source = "events_and_checkpoint"
		}
		// A final receiver claim in a checkpoint is not a coordinator terminal
		// event. Never promote verified or overwrite an observed terminal state.
		for agentID, a := range cp.State.Agents {
			if a.SecurityTrust == nil || a.OperationalReliability == nil || cp.SavedAt.IsZero() {
				s.Warnings = appendSessionWarning(s.Warnings, "checkpoint_trust_observation_missing_values_or_time")
				continue
			}
			id := sessionID(agentID)
			if id == "" || id == "unknown" {
				continue
			}
			idx := -1
			for i := range s.Agents {
				if s.Agents[i].ID == id {
					idx = i
					break
				}
			}
			if idx == -1 {
				if len(s.Agents) >= maxConsoleCandidates {
					s.Warnings = appendSessionWarning(s.Warnings, "observed_agent_limit_256")
					break
				}
				s.Agents = append(s.Agents, SessionAgent{ID: id, History: []SessionTrustPoint{}, Transitions: []SessionEvent{}, Evidence: map[string]int{}})
				idx = len(s.Agents) - 1
			}
			agent := &s.Agents[idx]
			latest := time.Time{}
			for _, prior := range agent.History {
				if prior.Timestamp.After(latest) {
					latest = prior.Timestamp
				}
			}
			p := SessionTrustPoint{Timestamp: cp.SavedAt, SecurityTrust: finiteMetric(*a.SecurityTrust, true), OperationalReliability: finiteMetric(*a.OperationalReliability, true), Source: "checkpoint", Sequence: 0, State: sessionCode(a.AgentState)}
			if p.SecurityTrust == nil || p.OperationalReliability == nil || *p.SecurityTrust < 0 || *p.SecurityTrust > 1 || *p.OperationalReliability < 0 || *p.OperationalReliability > 1 {
				s.Warnings = appendSessionWarning(s.Warnings, "checkpoint_trust_value_invalid")
				continue
			}
			if len(agent.History) < maxReplayLines {
				agent.History = append(agent.History, p)
			} else {
				s.Warnings = appendSessionWarning(s.Warnings, "agent_trust_point_limit_20000")
			}
			if !cp.SavedAt.Before(latest) {
				agent.SecurityTrust, agent.OperationalReliability = p.SecurityTrust, p.OperationalReliability
				agent.State = sessionCode(a.AgentState)
			}
		}
		if len(m.opts.Secret) == 0 {
			s.Warnings = append(s.Warnings, "checkpoint_mac_not_checked_no_secret")
		}
	}
	sort.Slice(s.Lanes, func(i, j int) bool { return s.Lanes[i].ID < s.Lanes[j].ID })
	sort.Slice(s.Agents, func(i, j int) bool { return s.Agents[i].ID < s.Agents[j].ID })
	for i := range s.Agents {
		sort.SliceStable(s.Agents[i].History, func(a, b int) bool { return s.Agents[i].History[a].Timestamp.Before(s.Agents[i].History[b].Timestamp) })
	}
}

func (m *SessionModel) receipts(s *SessionSnapshot) {
	root := m.opts.ReplayDir
	if root == "" {
		root = filepath.Dir(m.opts.EventsPath)
	}
	paths := []string{filepath.Join(root, "run-receipt.json")}
	if m.opts.ReceiptPath != "" && filepath.Clean(m.opts.ReceiptPath) != filepath.Clean(paths[0]) {
		paths = append(paths, m.opts.ReceiptPath)
	}
	for _, path := range paths {
		data, err := sessionReadPublic(path, 1<<20)
		if err != nil {
			if path == m.opts.ReceiptPath {
				s.Warnings = appendSessionWarning(s.Warnings, "external_receipt_unavailable")
			}
			continue
		}
		var receipt struct {
			Fault struct {
				Target string    `json:"target_receiver"`
				Start  time.Time `json:"stop_issued_utc"`
				End    time.Time `json:"stop_completed_utc"`
			} `json:"fault"`
			FaultEffective *bool `json:"fault_effective"`
		}
		if json.Unmarshal(data, &receipt) != nil {
			s.Warnings = append(s.Warnings, "fault_receipt_decode_failed")
			continue
		}
		if receipt.FaultEffective != nil {
			s.FaultEffective = receipt.FaultEffective
		}
		for _, item := range []struct {
			when time.Time
			kind string
		}{{receipt.Fault.Start, "fault_started"}, {receipt.Fault.End, "fault_completed"}} {
			if !item.when.IsZero() {
				duplicate := false
				for _, prior := range s.Markers {
					if prior.Type == item.kind && prior.Timestamp.Equal(item.when) && prior.LaneID == sessionID(receipt.Fault.Target) {
						duplicate = true
						break
					}
				}
				if !duplicate {
					s.Markers = append(s.Markers, SessionEvent{Timestamp: item.when, LaneID: sessionID(receipt.Fault.Target), Type: item.kind, Reason: "operator_fault_receipt"})
				}
			}
		}
		if !receipt.Fault.Start.IsZero() {
			s.Warnings = append(s.Warnings, "fault_markers_are_unsigned_operator_receipt_observations")
		}
	}
}
