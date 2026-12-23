package transferctl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/evaluation"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/tlsutil"
)

type Monitor struct {
	mu                  sync.RWMutex
	opts                Options
	manifest            *manifest.Manifest
	key                 []byte
	client              *http.Client
	snapshot            Snapshot
	lastGood            map[string]time.Time
	statusValidator     func(receiver.SessionStatus) error
	statusLoader        func(context.Context) (receiver.SessionStatus, error)
	checkpointValidator func(checkpointEnvelope) error
}

type checkpointEnvelope struct {
	Version        int              `json:"version"`
	FileID         string           `json:"file_id"`
	SessionID      string           `json:"session_id"`
	SavedAt        time.Time        `json:"saved_at"`
	State          *scheduler.State `json:"state"`
	ManifestDigest string           `json:"manifest_digest,omitempty"`
	Lifecycle      string           `json:"lifecycle,omitempty"`
}

func NewMonitor(opts Options) (*Monitor, error) {
	if opts.EventBuffer <= 0 {
		opts.EventBuffer = 200
	}
	if opts.EventBuffer > 10000 {
		return nil, errors.New("event buffer cannot exceed 10000")
	}
	if opts.StaleAfter <= 0 {
		opts.StaleAfter = 15 * time.Second
	}
	if opts.ReceiverURL != "" {
		parsed, err := url.Parse(opts.ReceiverURL)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil, errors.New("receiver must be an absolute HTTP(S) URL")
		}
		if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, errors.New("receiver URL must not contain credentials, query parameters, or fragments")
		}
	}
	var m *manifest.Manifest
	var err error
	if opts.ManifestPath != "" {
		m, err = manifest.Load(opts.ManifestPath)
		if err != nil {
			return nil, fmt.Errorf("load manifest: %w", err)
		}
	}
	var key []byte
	if opts.Secret != "" || opts.SecretFile != "" || os.Getenv("TRANSFER_SECRET") != "" {
		key, err = configutil.LoadSecret(opts.Secret, opts.SecretFile, "TRANSFER_SECRET")
		if err != nil {
			return nil, fmt.Errorf("load authentication secret: %w", err)
		}
	}
	client, err := tlsutil.HTTPClient(opts.CAFile, opts.CertFile, opts.KeyFile, opts.ServerName, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("configure receiver client: %w", err)
	}
	mon := &Monitor{opts: opts, manifest: m, key: key, client: client, lastGood: make(map[string]time.Time)}
	mon.snapshot.Sources = make(map[string]SourceHealth)
	return mon, nil
}

func (m *Monitor) Snapshot() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, _ := json.Marshal(m.snapshot)
	var copy Snapshot
	_ = json.Unmarshal(data, &copy)
	return copy
}

func (m *Monitor) Refresh(ctx context.Context) Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	next := Snapshot{GeneratedAt: now, Sources: make(map[string]SourceHealth)}
	next.Mode = "REPLAY"
	if m.opts.ReceiverURL != "" {
		next.Mode = "LIVE"
	}
	if m.manifest != nil {
		next.SessionID = m.manifest.SessionID
		next.Overview.ManifestVersion = m.manifest.FormatVersion
		next.Overview.DigestAlgorithm = m.manifest.DigestAlgorithm
		next.Overview.TotalChunks = m.manifest.TotalChunks
		next.Overview.TotalBytes = m.manifest.TotalFileSize
		next.Overview.StorageProfile = m.manifest.StorageProfile
		next.Overview.Verification = m.manifest.VerificationMode
		next.Overview.Encryption = m.manifest.Encryption.Enabled
		next.Overview.KeyEnvelope = "not configured"
		if m.manifest.KeyEnvelope != nil {
			next.Overview.KeyEnvelope = "configured (protected)"
		}
		next.Overview.FinalValidation = "pending"
	}

	status, statusErr := m.loadStatus(ctx)
	m.setHealth(&next, "receiver", statusErr, now)
	if statusErr == nil {
		next.SessionID = status.SessionID
		next.Overview.Lifecycle = status.Lifecycle
		next.Overview.CompletedChunks = status.CompletedChunks
		next.Overview.TotalChunks = status.TotalChunks
		if status.Version >= 3 {
			next.Overview.CompletedChunks = len(status.SatisfiedChunks)
		}
		if m.manifest != nil {
			seen := map[int]bool{}
			for _, index := range status.VerifiedChunks {
				if index >= 0 && index < len(m.manifest.Chunks) && !seen[index] {
					next.Overview.VerifiedBytes += m.manifest.Chunks[index].Size
					seen[index] = true
				}
			}
			if status.FinalFileVerified {
				next.Overview.VerifiedBytes = m.manifest.TotalFileSize
			}
			next.Overview.VerifiedBytes = min(next.Overview.VerifiedBytes, m.manifest.TotalFileSize)
		}
		next.Overview.FinalVerified = status.FinalFileVerified
		if status.FinalFileVerified {
			next.Overview.FinalValidation = "verified"
		} else if status.FinalFileError != "" {
			next.Overview.FinalValidation = "failed"
		}
		for _, group := range status.ErasureGroups {
			if group.Reconstructed || group.VerifiedShards >= group.RequiredShards {
				next.Overview.CompletedGroups++
			}
		}
		next.Overview.TotalGroups = len(status.ErasureGroups)
		if status.TotalChunks > 0 {
			next.Overview.Progress = float64(next.Overview.CompletedChunks) / float64(status.TotalChunks)
		}
	} else if previous, ok := m.snapshot.Sources["receiver"]; ok && !previous.LastSuccess.IsZero() {
		next.Overview = m.snapshot.Overview
		next.SessionID = m.snapshot.SessionID
	}

	events, trace, eventStats, identities, eventErr := m.loadEvents()
	m.setOptionalHealth(&next, "events", m.opts.EventsPath, eventErr, now)
	if eventErr == nil {
		next.Events, next.Trace = events, trace
		next.Decisions = eventStats.decisions
		applyEventSummary(&next.Overview, eventStats)
		if m.opts.ReceiverURL == "" && eventStats.finalVerified {
			next.SessionID = eventStats.session
			next.Overview.FinalVerified = true
			next.Overview.FinalValidation = "verified (authenticated replay)"
			next.Overview.Lifecycle = "completed"
			next.Overview.VerifiedBytes = eventStats.finalBytes
			next.Overview.CompletedChunks = next.Overview.TotalChunks
			next.Overview.Progress = 1
		}
	} else {
		next.Events, next.Trace = m.snapshot.Events, m.snapshot.Trace
		next.Decisions = m.snapshot.Decisions
	}

	agents, overview, checkpointTrace, checkpointErr := m.loadCheckpoint()
	m.setOptionalHealth(&next, "checkpoint", m.opts.CheckpointPath, checkpointErr, now)
	if checkpointErr == nil {
		if next.Trace.Timestamp.IsZero() {
			next.Trace = checkpointTrace
		}
		for i := range agents {
			if keyStatus, ok := identities[agents[i].ID]; ok {
				agents[i].KeyStatus = keyStatus
			}
			for _, candidate := range next.Trace.Candidates {
				if ShortID(candidate.AgentID) == agents[i].ID {
					agents[i].FailureDomain = candidate.FailureDomain
				}
			}
		}
		next.Agents = agents
		next.Overview.Policy = overview.Policy
		next.Overview.EvidenceMode = overview.EvidenceMode
		next.Overview.ReceiptProtocol = overview.ReceiptProtocol
		next.Overview.ContentClaimProtocol = overview.ContentClaimProtocol
		next.Overview.CheckpointAuthenticated = overview.CheckpointAuthenticated
		next.Overview.SharedNetwork = overview.SharedNetwork
		next.Overview.Pending, next.Overview.InProgress = overview.Pending, overview.InProgress
		next.Overview.Rejected, next.Overview.Failed = overview.Rejected, overview.Failed
		next.Overview.Retries = overview.Retries
		if statusErr != nil && !next.Overview.FinalVerified {
			next.Overview.VerifiedBytes = overview.VerifiedBytes
		}
		next.Overview.DegradedDiversity = next.Trace.DegradedDiversity
		if next.Overview.ElapsedMS > 0 {
			next.Overview.ThroughputMbps = float64(next.Overview.VerifiedBytes) * 8 / 1000 / float64(next.Overview.ElapsedMS)
		}
	} else {
		next.Agents = m.snapshot.Agents
	}

	evidence, evidenceErr := m.loadEvidence()
	m.setOptionalHealth(&next, "evidence", m.opts.EvidencePath, evidenceErr, now)
	if evidenceErr == nil {
		next.Evidence = evidence
	} else {
		next.Evidence = m.snapshot.Evidence
	}
	next.Trace = sanitizeTrace(next.Trace)
	next.State = aggregateState(next.Sources, m.opts.ReceiverURL != "")
	m.snapshot = next
	return m.snapshotUnlocked()
}

func sanitizeTrace(trace scheduler.CausalDecisionTrace) scheduler.CausalDecisionTrace {
	trace.ConfigDigest = ShortID(trace.ConfigDigest)
	trace.SelectedAgent = ShortID(trace.SelectedAgent)
	trace.Reason = safeReason(trace.Reason)
	trace.ConstraintRelaxation = safeReason(trace.ConstraintRelaxation)
	for i := range trace.Candidates {
		trace.Candidates[i].AgentID = ShortID(trace.Candidates[i].AgentID)
		trace.Candidates[i].Exclusion = safeReason(trace.Candidates[i].Exclusion)
		for j := range trace.Candidates[i].ReasonCodes {
			trace.Candidates[i].ReasonCodes[j] = safeReason(trace.Candidates[i].ReasonCodes[j])
		}
	}
	return trace
}

func (m *Monitor) snapshotUnlocked() Snapshot {
	data, _ := json.Marshal(m.snapshot)
	var copy Snapshot
	_ = json.Unmarshal(data, &copy)
	return copy
}

func (m *Monitor) setHealth(next *Snapshot, name string, err error, now time.Time) {
	if err == nil {
		m.lastGood[name] = now
		next.Sources[name] = SourceHealth{State: Connected, LastSuccess: now}
		return
	}
	last := m.lastGood[name]
	state := Disconnected
	if !last.IsZero() && now.Sub(last) <= m.opts.StaleAfter {
		state = Stale
	}
	next.Sources[name] = SourceHealth{State: state, LastSuccess: last, Error: safeError(err)}
}

func (m *Monitor) setOptionalHealth(next *Snapshot, name, path string, err error, now time.Time) {
	if path == "" {
		next.Sources[name] = SourceHealth{State: Disconnected, Error: "not configured"}
		return
	}
	m.setHealth(next, name, err, now)
}

func aggregateState(sources map[string]SourceHealth, receiverRequired bool) ConnectionState {
	if receiverRequired {
		return sources["receiver"].State
	}
	connected, stale := false, false
	for _, source := range sources {
		connected = connected || source.State == Connected
		stale = stale || source.State == Stale
	}
	if connected {
		return Connected
	}
	if stale {
		return Stale
	}
	return Disconnected
}

func (m *Monitor) loadStatus(ctx context.Context) (receiver.SessionStatus, error) {
	if m.statusLoader != nil {
		return m.statusLoader(ctx)
	}
	if m.opts.ReceiverURL == "" {
		return receiver.SessionStatus{}, errors.New("receiver not configured")
	}
	if m.manifest == nil || len(m.key) == 0 {
		return receiver.SessionStatus{}, errors.New("manifest and authentication secret are required")
	}
	endpoint, err := url.Parse(strings.TrimRight(m.opts.ReceiverURL, "/") + "/status")
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	q := endpoint.Query()
	q.Set("session_id", m.manifest.SessionID)
	endpoint.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return receiver.SessionStatus{}, fmt.Errorf("receiver status HTTP %d", resp.StatusCode)
	}
	var status receiver.SessionStatus
	decoder := json.NewDecoder(resp.Body)
	if err := decoder.Decode(&status); err != nil {
		return status, err
	}
	fields := status.AuthFields()
	if !transfercrypto.VerifyStatusSignature(m.key, fields, status.Signature) {
		return status, errors.New("receiver status authentication failed")
	}
	if status.SessionID != m.manifest.SessionID || status.ManifestDigest != manifest.IdentityDigest(m.manifest) {
		return status, errors.New("receiver status manifest identity mismatch")
	}
	if m.statusValidator != nil {
		if err := m.statusValidator(status); err != nil {
			return status, err
		}
	}
	return status, nil
}

type eventSummary struct {
	decisions     []EventView
	finalVerified bool
	finalBytes    int64
	session       string
	first, last   time.Time
	verifiedBytes int64
	resumed       bool
	resumeChunks  int
}

func (m *Monitor) loadEvents() ([]EventView, scheduler.CausalDecisionTrace, eventSummary, map[string]string, error) {
	if m.opts.EventsPath == "" {
		return nil, scheduler.CausalDecisionTrace{}, eventSummary{}, nil, errors.New("events not configured")
	}
	f, err := storageutil.OpenShared(m.opts.EventsPath)
	if err != nil {
		return nil, scheduler.CausalDecisionTrace{}, eventSummary{}, nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 8<<20)
	previous := ""
	events := make([]EventView, 0)
	var trace scheduler.CausalDecisionTrace
	stats := eventSummary{}
	identities := map[string]string{}
	for scanner.Scan() {
		var event metrics.Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return nil, trace, stats, identities, fmt.Errorf("decode audit event: %w", err)
		}
		if event.PreviousHash != previous || event.EventHash == "" || metrics.ComputeEventHash(event) != event.EventHash {
			return nil, trace, stats, identities, errors.New("event hash chain validation failed")
		}
		if len(m.key) == 0 || !metrics.VerifyEventMAC(event, m.key) {
			return nil, trace, stats, identities, errors.New("event audit MAC validation failed")
		}
		previous = event.EventHash
		if m.manifest != nil && event.SessionID != "" && event.SessionID != m.manifest.SessionID {
			continue
		}
		view := eventView(event)
		if raw, ok := event.Metrics["causal_trace"]; ok {
			data, _ := json.Marshal(raw)
			var decision scheduler.CausalDecisionTrace
			if json.Unmarshal(data, &decision) == nil && !decision.Timestamp.IsZero() {
				decision = sanitizeTrace(decision)
				view.Decision = &decision
			}
		}
		if len(events) == m.opts.EventBuffer {
			copy(events, events[1:])
			events[len(events)-1] = view
		} else {
			events = append(events, view)
		}
		if view.Decision != nil && view.Decision.CaptureVersion == 1 && (view.Type == "task_published" || view.Type == "scheduler_suppressed") {
			if len(stats.decisions) == maxConsoleDecisions {
				copy(stats.decisions, stats.decisions[1:])
				stats.decisions[len(stats.decisions)-1] = view
			} else {
				stats.decisions = append(stats.decisions, view)
			}
		}
		if stats.first.IsZero() {
			stats.first = event.Timestamp
		}
		stats.last = event.Timestamp
		if event.Type == "final" && event.Status == "verified" {
			stats.finalVerified = true
			stats.finalBytes = event.Bytes
			stats.session = event.SessionID
		}
		if event.Type == "result" && event.Status == "completed" {
			stats.verifiedBytes += event.Bytes
		}
		if event.Type == "session_resumed" {
			stats.resumed = true
			stats.resumeChunks = intMetric(event.Metrics["verified_chunks"])
		}
		if event.Type == "agent_key_lifecycle" || event.Type == "agent_revocation_enforced" {
			identities[ShortID(event.AgentID)] = safeReason(event.Status)
		}
		if raw, ok := event.Metrics["causal_trace"]; ok {
			encoded, _ := json.Marshal(raw)
			var candidate scheduler.CausalDecisionTrace
			if json.Unmarshal(encoded, &candidate) == nil && !candidate.Timestamp.IsZero() {
				trace = candidate
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, trace, stats, identities, err
	}
	return events, trace, stats, identities, nil
}

func intMetric(value any) int {
	switch n := value.(type) {
	case int:
		return n
	case float64:
		return int(n)
	case json.Number:
		v, _ := n.Int64()
		return int(v)
	}
	return 0
}
func applyEventSummary(o *Overview, s eventSummary) {
	if !s.first.IsZero() && !s.last.Before(s.first) {
		o.ElapsedMS = s.last.Sub(s.first).Milliseconds()
	}
	o.Resumed = s.resumed
	// A count alone does not identify restored chunk sizes. Keep unknown until
	// exact indices or an explicit measured byte count are available.
	if o.ElapsedMS > 0 {
		o.ThroughputMbps = float64(o.VerifiedBytes) * 8 / 1000 / float64(o.ElapsedMS)
	}
}

func eventView(event metrics.Event) EventView {
	taskID, _ := event.Metrics["task_id"].(string)
	details := map[string]any{}
	for _, key := range []string{"policy", "outcome", "from", "to", "security_trust", "operational_reliability", "performance_score", "shared_network_degraded", "network_failure_rate", "reassigned", "retry", "key_status", "group_id", "shard_index", "reconstructed_erasure_groups", "total_erasure_groups", "decision_reason"} {
		if value, ok := event.Metrics[key]; ok {
			details[key] = value
		}
	}
	reference := fmt.Sprintf("chunk:%d", event.ChunkIndex)
	if group, ok := details["group_id"]; ok {
		reference = "group:" + stringify(group)
	}
	if shard, ok := details["shard_index"]; ok {
		reference += "/shard:" + stringify(shard)
	}
	return EventView{TaskID: taskID, Attempt: event.Attempt, Timestamp: event.Timestamp, Category: eventCategory(event), Type: safeReason(event.Type), AgentID: ShortID(event.AgentID), ChunkIndex: event.ChunkIndex, Reference: reference, Status: safeReason(event.Status), Reason: safeReason(event.Reason), DurationMS: event.DurationMS, Trace: ShortID(event.TraceID), Details: RedactMap(details)}
}

func eventCategory(event metrics.Event) string {
	text := strings.ToLower(event.Type + " " + event.Status + " " + event.Reason)
	for _, token := range []string{"identity", "keyring", "key_lifecycle", "signature", "capability"} {
		if strings.Contains(text, token) {
			return "identity"
		}
	}
	for _, token := range []string{"quarantine", "security", "hash", "tamper", "replay", "receipt", "revok", "aead", "merkle", "hmac"} {
		if strings.Contains(text, token) {
			return "security"
		}
	}
	for _, token := range []string{"timeout", "network", "stale", "unavailable", "failure"} {
		if strings.Contains(text, token) {
			return "reliability"
		}
	}
	for _, token := range []string{"recover", "probation", "resume", "restart"} {
		if strings.Contains(text, token) {
			return "recovery"
		}
	}
	return "scheduling"
}

func (m *Monitor) loadCheckpoint() ([]AgentView, Overview, scheduler.CausalDecisionTrace, error) {
	if m.opts.CheckpointPath == "" {
		return nil, Overview{}, scheduler.CausalDecisionTrace{}, errors.New("checkpoint not configured")
	}
	data, err := storageutil.ReadFile(m.opts.CheckpointPath)
	if err != nil {
		return nil, Overview{}, scheduler.CausalDecisionTrace{}, err
	}
	var envelope checkpointEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&envelope); err != nil {
		return nil, Overview{}, scheduler.CausalDecisionTrace{}, err
	}
	if envelope.State == nil {
		return nil, Overview{}, scheduler.CausalDecisionTrace{}, errors.New("checkpoint has no scheduler state")
	}
	if m.checkpointValidator != nil {
		if err := m.checkpointValidator(envelope); err != nil {
			return nil, Overview{}, scheduler.CausalDecisionTrace{}, err
		}
	}
	authenticated := false
	if envelope.Version >= 5 && len(m.key) > 0 {
		if err := scheduler.VerifyCheckpointMAC(data, m.key); err != nil {
			return nil, Overview{}, scheduler.CausalDecisionTrace{}, err
		}
		authenticated = true
	}
	if m.manifest != nil && (envelope.FileID != m.manifest.FileID || envelope.SessionID != m.manifest.SessionID || (envelope.ManifestDigest != "" && envelope.ManifestDigest != manifest.IdentityDigest(m.manifest))) {
		return nil, Overview{}, scheduler.CausalDecisionTrace{}, errors.New("checkpoint manifest identity mismatch")
	}
	state := envelope.State
	agents := make([]AgentView, 0, len(state.Agents))
	for id, stats := range state.Agents {
		if stats == nil {
			continue
		}
		keyStatus := "unknown"
		if stats.AgentKeyID != "" {
			keyStatus = "active"
		}
		if stats.Revoked {
			keyStatus = "revoked"
		}
		schedulingStatus := string(stats.AgentState)
		if stats.Revoked {
			schedulingStatus = "revoked"
		} else if !stats.Registered {
			schedulingStatus = "unavailable"
		} else if schedulingStatus == "" {
			schedulingStatus = "eligible"
		}
		agents = append(agents, AgentView{ID: ShortID(id), State: stats.AgentState, Registered: stats.Registered, Revoked: stats.Revoked, KeyStatus: keyStatus, SchedulingStatus: schedulingStatus, SecurityTrust: stats.SecurityTrust, OperationalTrust: stats.OperationalReliability, PerformanceScore: stats.PerformanceScore, Assigned: stats.Assigned, Completed: stats.Completed, Rejected: stats.Rejected, Timeouts: stats.Timeout, InFlight: max(stats.HeartbeatInFlight, stats.ActiveAssignments), Capacity: stats.Capacity, AvailableSlots: stats.AvailableSlots, QueueDepth: stats.QueueDepth, PredictedReliability: stats.PredictedOperationalReliability, LastSeen: stats.LastSeen, LastReason: safeReason(stats.LastTransitionReason)})
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].ID < agents[j].ID })
	overview := Overview{Policy: string(state.Policy), SharedNetwork: state.SharedNetworkDegraded, CheckpointAuthenticated: authenticated}
	meta := state.EvidenceMetadata()
	overview.EvidenceMode, _ = meta["evidence_mode"].(string)
	overview.ReceiptProtocol, _ = meta["receipt_protocol"].(int)
	overview.ContentClaimProtocol, _ = meta["content_claim_protocol"].(int)
	for _, stats := range state.Agents {
		if stats != nil {
			overview.VerifiedBytes += stats.VerifiedBytes
		}
	}
	for _, chunk := range state.Chunks {
		if chunk == nil {
			continue
		}
		overview.Retries += max(0, chunk.Attempt-1)
		switch chunk.State {
		case scheduler.StatePending:
			overview.Pending++
		case scheduler.StateInProgress:
			overview.InProgress++
		case scheduler.StateRejected:
			overview.Rejected++
		case scheduler.StateFailed:
			overview.Failed++
		}
	}
	return agents, overview, state.LastDecisionTrace, nil
}

func (m *Monitor) loadEvidence() ([]EvidenceView, error) {
	if m.opts.EvidencePath == "" {
		return nil, errors.New("evidence not configured")
	}
	root := m.opts.EvidencePath
	if info, err := os.Stat(root); err != nil {
		return nil, err
	} else if !info.IsDir() {
		root = filepath.Dir(root)
	}
	scan, err := evaluation.ScanEvidence(root)
	if err != nil {
		return nil, err
	}
	views := make([]EvidenceView, 0, len(scan.Records))
	for _, record := range scan.Records {
		rel, relErr := filepath.Rel(root, record.Path)
		if relErr != nil {
			rel = filepath.Base(record.Path)
		}
		view := EvidenceView{Path: filepath.ToSlash(rel), Classification: record.Classification, Reasons: record.Reasons, Metrics: map[string]string{}}
		if filepath.Base(record.Path) == "result.json" {
			view = m.stage5EvidenceView(record.Path, view)
		}
		if filepath.Base(record.Path) == "result-bundle.json" {
			b, _ := evaluation.ValidateBundle(record.Path)
			if len(m.key) > 0 && record.Classification == "integrity_checked_authentication_not_reverified" {
				_, problems := evaluation.AuthenticateBundle(record.Path, m.key)
				if len(problems) == 0 {
					view.Classification = "event_macs_reverified"
					view.Reasons = []string{"Derived metric fields are not authenticated by event MACs."}
				} else {
					view.Classification = "invalid_tampered"
					view.Reasons = problems
				}
			}
			view.RunID, view.Scenario, view.Mode, view.Validity, view.Seed, view.EvidenceClass = b.RunID, b.ScenarioID, b.Mode, b.Validity.Status, b.Seed, b.EvidenceClass
			for _, name := range []string{"transfer_completion_time", "verified_throughput", "cryptographic_verification_time", "coordination_scheduling_time", "retransmitted_or_reassigned_bytes", "suspicious_agent_precision", "suspicious_agent_recall", "suspicious_agent_false_positive_rate", "fault_to_quarantine_time", "selective_reassignment_success_rate", "erasure_reconstruction_success"} {
				if metric, ok := b.Metrics[name]; ok {
					view.Metrics[name] = formatMetric(metric)
				}
			}
		}
		views = append(views, view)
	}
	return views, nil
}

func (m *Monitor) stage5EvidenceView(resultPath string, view EvidenceView) EvidenceView {
	if len(m.key) == 0 {
		return view
	}
	eventPath := filepath.Join(filepath.Dir(resultPath), "events.jsonl")
	f, err := os.Open(eventPath)
	if err != nil {
		return view
	}
	defer f.Close()
	a, err := metrics.AnalyzeJSONLWithAuditKey(f, nil, m.key)
	if err != nil || !a.EventChainValidated || !a.EventChainValid || !a.AuditMACValidated || !a.AuditMACValid {
		view.Classification = "invalid_tampered"
		view.Reasons = []string{"Stage 5 audit events failed chain/MAC authentication"}
		return view
	}
	var run struct {
		Scenario   string `json:"scenario"`
		Mode       string `json:"mode"`
		Result     string `json:"result"`
		HashMatch  bool   `json:"hash_match"`
		DurationMS int64  `json:"duration_ms"`
	}
	data, err := os.ReadFile(resultPath)
	if err != nil || json.Unmarshal(data, &run) != nil {
		return view
	}
	view.Classification = "stage5_events_authenticated_result_unsealed"
	view.Scenario, view.Mode, view.Validity = safeReason(run.Scenario), safeReason(run.Mode), safeReason(run.Result)
	view.Metrics["launcher_duration"] = fmt.Sprintf("%d ms (self-reported)", run.DurationMS)
	view.Metrics["hash_match"] = fmt.Sprintf("%t (self-reported)", run.HashMatch)
	view.Metrics["authenticated_final"] = fmt.Sprintf("%t", a.FinalVerified)
	view.Reasons = []string{"Audit events authenticate with the supplied key; result.json fields are not MAC-sealed."}
	return view
}

func formatMetric(metric evaluation.Metric) string {
	if metric.Applicability != "measured" || metric.Value == nil {
		if reason := safeReason(metric.Reason); reason != "" {
			return "N/A: " + reason
		}
		return "N/A"
	}
	return fmt.Sprintf("%.4g %s", *metric.Value, metric.Unit)
}
