package transferctl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

const maxReplayBytes, maxReplayLines, maxReplayRuns, replayPageSize = 32 << 20, 20000, 32, 100

// Replay consumes saved batch artifacts only. It never executes experiments,
// discovers credentials, or uses checkpoints to invent earlier transitions.
type ReplayOptions struct {
	Root     string
	Secret   []byte
	Security batch.SecurityOptions
}
type ReplayCatalog struct {
	mu     sync.RWMutex
	closed bool
	opts   ReplayOptions
	roots  map[string]string
	ids    []string
}
type ConsoleReplayRun struct {
	ID           string              `json:"id"`
	BatchID      string              `json:"batch_id,omitempty"`
	CreatedAt    time.Time           `json:"created_at,omitempty"`
	State        string              `json:"state"`
	Reason       string              `json:"reason,omitempty"`
	Files        []ConsoleReplayFile `json:"files"`
	AuditLines   int                 `json:"audit_lines"`
	Evidence     string              `json:"evidence"`
	Completeness string              `json:"completeness"`
	Digest       string              `json:"digest,omitempty"`
}
type ConsoleReplayFile struct {
	TaskID      string `json:"task_id"`
	Name        string `json:"name"`
	TotalChunks int    `json:"total_chunks"`
}
type ConsoleReplayFacts struct {
	Allocations             int `json:"allocations"`
	RetryPublications       int `json:"retry_publications"`
	VerifiedTransitions     int `json:"verified_transitions"`
	AuthenticatedRejections int `json:"authenticated_rejections"`
	UnsuccessfulResults     int `json:"unsuccessful_results"`
	ResumeObservations      int `json:"resume_observations"`
}
type ConsoleReplayEvent struct {
	Sequence             int                       `json:"sequence"`
	Timestamp            time.Time                 `json:"timestamp"`
	OffsetMS             int64                     `json:"offset_ms"`
	Type                 string                    `json:"type"`
	Kind                 string                    `json:"kind"`
	TaskID               string                    `json:"task_id,omitempty"`
	AgentID              string                    `json:"agent_id,omitempty"`
	ChunkIndex           *int                      `json:"chunk_index"`
	Attempt              int                       `json:"attempt"`
	Status               string                    `json:"status"`
	Reason               string                    `json:"reason"`
	Evidence             string                    `json:"evidence"`
	SourceClassification string                    `json:"source_classification"`
	Facts                ConsoleReplayFacts        `json:"facts"`
	Decision             *ConsoleDecision          `json:"decision,omitempty"`
	DiagnosticSignals    []ConsoleDiagnosticSignal `json:"diagnostic_signals"`
}
type ConsoleReplayQuery struct {
	Cursor               int
	TaskID, Kind, Digest string
}
type ConsoleReplayPage struct {
	Run        ConsoleReplayRun     `json:"run"`
	Events     []ConsoleReplayEvent `json:"events"`
	NextCursor *int                 `json:"next_cursor"`
	Facts      ConsoleReplayFacts   `json:"facts"`
	Limit      int                  `json:"limit"`
	Diagnosis  ConsoleDiagnosis     `json:"diagnosis"`
}

func replayError(code string) error { return ConsoleFeatureError{503, code} }

func NewReplayCatalog(o ReplayOptions) (*ReplayCatalog, error) {
	if o.Root == "" || len(o.Secret) == 0 {
		return nil, errors.New("replay root and existing authentication secret are required")
	}
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return nil, replayError("replay_root_unavailable")
	}
	if _, err = batch.SafeJoin(root, "batch.json"); err != nil {
		return nil, replayError("replay_root_unsafe")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, replayError("replay_root_unavailable")
	}
	o.Root = root
	o.Secret = append([]byte(nil), o.Secret...)
	c := &ReplayCatalog{opts: o, roots: map[string]string{}}
	add := func(state string) {
		sum := sha256.Sum256([]byte("console-replay/v1\x00" + state))
		id := hex.EncodeToString(sum[:16])
		c.ids = append(c.ids, id)
		c.roots[id] = state
	}
	if _, err := os.Stat(filepath.Join(root, "batch.json")); err == nil {
		add(root)
		return c, nil
	}
	f, err := os.Open(root)
	if err != nil {
		return nil, replayError("replay_root_unavailable")
	}
	defer f.Close()
	entries, err := f.ReadDir(257)
	if err != nil && err != io.EOF {
		return nil, replayError("replay_root_unavailable")
	}
	if len(entries) > 256 {
		return nil, replayError("replay_catalog_limit")
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		state, err := batch.SafeJoin(root, e.Name())
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(state, "batch.json")); err != nil {
			continue
		}
		if len(c.ids) == maxReplayRuns {
			return nil, replayError("replay_catalog_limit")
		}
		add(state)
	}
	return c, nil
}

func replayRegular(root, rel string, limit int64) (string, error) {
	p, err := batch.SafeJoin(root, rel)
	if err != nil {
		return "", replayError("replay_artifact_unsafe")
	}
	i, err := os.Lstat(p)
	if err != nil || !i.Mode().IsRegular() {
		return "", replayError("replay_artifact_unavailable")
	}
	if i.Size() > limit {
		return "", replayError("replay_artifact_limit")
	}
	return p, nil
}

// Historical validity is checked at signed plan creation. Current revocation
// tombstones are still authoritative; replay does not authorize execution.
func replayTrust(r *identity.Keyring, agent, key string, at time.Time) error {
	if r == nil {
		return replayError("replay_trusted_keys_missing")
	}
	for _, record := range r.Records() {
		if record.AgentID == agent && record.KeyID == key && record.Status == identity.KeyRevoked {
			return replayError("replay_trusted_key_revoked")
		}
	}
	if _, err := r.PublicKey(agent, key, at); err != nil {
		return replayError("replay_trusted_key_unavailable")
	}
	return nil
}

func (c *ReplayCatalog) List(ctx context.Context) []ConsoleReplayRun {
	items := make([]ConsoleReplayRun, 0, len(c.ids))
	for _, id := range c.ids {
		page, err := c.Page(ctx, id, ConsoleReplayQuery{})
		if err != nil {
			code := "replay_artifact_unavailable"
			var e ConsoleFeatureError
			if errors.As(err, &e) {
				code = e.Code
			}
			items = append(items, ConsoleReplayRun{ID: id, State: "unavailable", Reason: code, Files: []ConsoleReplayFile{}, Evidence: "unknown", Completeness: "unknown"})
			continue
		}
		items = append(items, page.Run)
	}
	return items
}

func (c *ReplayCatalog) Page(ctx context.Context, id string, q ConsoleReplayQuery) (ConsoleReplayPage, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	page := ConsoleReplayPage{Events: []ConsoleReplayEvent{}, Limit: replayPageSize, Diagnosis: newConsoleDiagnosis(id)}
	if c.closed {
		return page, replayError("replay_closed")
	}
	root, ok := c.roots[id]
	if !ok {
		return page, ConsoleFeatureError{404, "replay_not_found"}
	}
	if q.Cursor < 0 || q.Cursor > maxReplayLines || (q.Kind != "" && !replayKind(q.Kind)) {
		return page, ConsoleFeatureError{400, "invalid_replay_query"}
	}
	planPath, err := replayRegular(root, "batch.json", 1<<20)
	if err != nil {
		return page, err
	}
	// Inspect bounded topology before batch.Load, which otherwise supports much
	// larger operational plans and loads every manifest during validation.
	planFile, err := storageutil.OpenShared(planPath)
	if err != nil {
		return page, replayError("replay_artifact_unavailable")
	}
	var topology batch.Plan
	decodeErr := json.NewDecoder(io.LimitReader(planFile, (1<<20)+1)).Decode(&topology)
	planFile.Close()
	if decodeErr != nil {
		return page, replayError("replay_plan_decode_failed")
	}
	if len(topology.Entries) > 128 {
		return page, replayError("replay_file_limit")
	}
	var topologyBytes int64
	for _, entry := range topology.Entries {
		if ctx.Err() != nil {
			return page, replayError("replay_read_cancelled")
		}
		path, err := replayRegular(root, "files/"+entry.TaskID+"/manifest.json", 32<<20)
		if err != nil {
			return page, err
		}
		info, err := os.Stat(path)
		if err != nil {
			return page, replayError("replay_artifact_unavailable")
		}
		topologyBytes += info.Size()
		if topologyBytes > 32<<20 {
			return page, replayError("replay_manifest_limit")
		}
	}
	p, err := batch.Load(root, c.opts.Secret, c.opts.Security)
	if err != nil {
		return page, replayError("replay_plan_authentication_failed")
	}
	if len(p.Entries) > 128 {
		return page, replayError("replay_file_limit")
	}
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() || p.CreatedAt.After(now.Add(30*time.Second)) {
		return page, replayError("replay_plan_time_invalid")
	}
	if p.Security != nil {
		if err := replayTrust(c.opts.Security.CoordinatorKeys, p.Security.CoordinatorID, p.Security.CoordinatorKeyID, p.CreatedAt); err != nil {
			return page, err
		}
		if err := replayTrust(c.opts.Security.ReceiverEvidenceKeys, p.Security.ReceiverID, p.Security.ReceiverEvidenceKeyID, p.CreatedAt); err != nil {
			return page, err
		}
		if c.opts.Security.AgentKeys == nil {
			return page, replayError("replay_trusted_keys_missing")
		}
	}
	page.Run = ConsoleReplayRun{ID: id, BatchID: consoleID(p.BatchID), CreatedAt: p.CreatedAt, State: "available", Files: []ConsoleReplayFile{}, Evidence: "coordinator_authenticated_observations", Completeness: "verified_prefix_terminal_unknown"}
	entries := map[string]batch.Entry{}
	var manifestBytes int64
	for _, e := range p.Entries {
		if ctx.Err() != nil {
			return page, replayError("replay_read_cancelled")
		}
		path, err := replayRegular(root, "files/"+e.TaskID+"/manifest.json", 32<<20)
		if err != nil {
			return page, err
		}
		info, err := os.Stat(path)
		if err != nil {
			return page, replayError("replay_artifact_unavailable")
		}
		manifestBytes += info.Size()
		if manifestBytes > 32<<20 {
			return page, replayError("replay_manifest_limit")
		}
		m, err := batch.LoadFile(root, e, c.opts.Secret)
		if err != nil {
			return page, replayError("replay_manifest_authentication_failed")
		}
		entries[e.TaskID] = e
		page.Run.Files = append(page.Run.Files, ConsoleReplayFile{TaskID: e.TaskID, Name: filepath.Base(filepath.FromSlash(e.RelativePath)), TotalChunks: m.TotalChunks})
	}
	if q.TaskID != "" {
		if _, ok := entries[q.TaskID]; !ok {
			return page, ConsoleFeatureError{400, "invalid_replay_task"}
		}
	}
	path, err := replayRegular(root, "events.jsonl", maxReplayBytes)
	if err != nil {
		return page, err
	}
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return page, replayError("replay_events_unavailable")
	}
	defer f.Close()
	hash := sha256.New()
	bounded := &io.LimitedReader{R: f, N: maxReplayBytes + 1}
	scanner := bufio.NewScanner(io.TeeReader(bounded, hash))
	scanner.Buffer(make([]byte, 64<<10), 8<<20)
	previous := ""
	var first time.Time
	anchored := false
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return page, replayError("replay_read_cancelled")
		}
		page.Run.AuditLines++
		if page.Run.AuditLines > maxReplayLines {
			return page, replayError("replay_event_limit")
		}
		e, decodeErr := decodeReplayEvent(scanner.Bytes())
		if decodeErr != nil {
			return page, replayError("replay_event_decode_failed")
		}
		if e.Timestamp.IsZero() || e.Timestamp.After(now.Add(30*time.Second)) {
			return page, replayError("replay_event_time_invalid")
		}
		if e.PreviousHash != previous || e.EventHash == "" || metrics.ComputeEventHash(e) != e.EventHash {
			return page, replayError("replay_event_chain_failed")
		}
		if !metrics.VerifyEventMAC(e, c.opts.Secret) {
			return page, replayError("replay_audit_mac_failed")
		}
		previous = e.EventHash
		if e.Type == "batch_started" || e.Type == "batch_completed" {
			digest, _ := e.Metrics["plan_digest"].(string)
			if e.SessionID != p.BatchID || digest != p.Digest() {
				return page, replayError("replay_event_identity_failed")
			}
			if e.Type == "batch_started" {
				anchored = true
			}
		}
		if !anchored {
			return page, replayError("replay_plan_anchor_missing")
		}
		if first.IsZero() {
			first = e.Timestamp
		}
		rawTask, hasTask := e.Metrics["task_id"]
		task, taskString := rawTask.(string)
		if hasTask && (!taskString || task == "") {
			return page, replayError("replay_event_identity_failed")
		}
		if e.Type == "receiver_confirmation" {
			stage, _ := e.Metrics["confirmation_stage"].(string)
			if stage == "file_final_status" && !hasTask || (stage == "batch_attestation" || stage == "completion_verification") && (hasTask || e.SessionID != p.BatchID || e.FileID != "") {
				return page, replayError("replay_event_identity_failed")
			}
		}
		switch e.Type {
		case "task_published", "scheduler_suppressed", "batch_result", "lease_timeout", "batch_reconciled":
			if !hasTask {
				return page, replayError("replay_event_identity_failed")
			}
		}
		if task != "" {
			entry, known := entries[task]
			if !known || e.SessionID != entry.SessionID || e.FileID != entry.FileID {
				return page, replayError("replay_event_identity_failed")
			}
		} else if e.SessionID != "" && e.SessionID != p.BatchID {
			return page, replayError("replay_event_identity_failed")
		}
		v := replayProjection(e, task, page.Run.AuditLines, first)
		v.DiagnosticSignals = diagnosticSignals(e, v)
		page.Diagnosis.observe(v.DiagnosticSignals)
		if v.ChunkIndex != nil {
			entry, known := entries[task]
			if !known || *v.ChunkIndex < 0 || *v.ChunkIndex >= page.Run.Files[replayFileIndex(page.Run.Files, entry.TaskID)].TotalChunks {
				return page, replayError("replay_chunk_identity_failed")
			}
		}
		switch v.Kind {
		case "allocation":
			page.Facts.Allocations++
			if e.Attempt > 1 {
				page.Facts.RetryPublications++
			}
		case "verified":
			page.Facts.VerifiedTransitions++
		case "rejection":
			page.Facts.AuthenticatedRejections++
		case "unsuccessful":
			page.Facts.UnsuccessfulResults++
		case "resume":
			page.Facts.ResumeObservations++
		}
		if e.Type == "batch_completed" {
			page.Run.Completeness = "terminal_event_observed"
		}
		v.Facts = page.Facts
		if v.Sequence <= q.Cursor || q.TaskID != "" && v.TaskID != q.TaskID || q.Kind != "" && v.Kind != q.Kind {
			continue
		}
		if len(page.Events) < replayPageSize {
			page.Events = append(page.Events, v)
		} else if page.NextCursor == nil {
			cursor := page.Events[len(page.Events)-1].Sequence
			page.NextCursor = &cursor
		}
	}
	if scanner.Err() != nil || bounded.N <= 0 {
		return page, replayError("replay_event_read_failed_or_limit")
	}
	if !anchored {
		return page, replayError("replay_plan_anchor_missing")
	}
	page.Run.Digest = hex.EncodeToString(hash.Sum(nil))
	if q.Digest != "" && q.Digest != page.Run.Digest {
		return page, ConsoleFeatureError{409, "replay_artifact_changed"}
	}
	page.Diagnosis.AuditDigest = page.Run.Digest
	page.Diagnosis.ObservedThrough = page.Run.AuditLines
	page.Diagnosis.Completeness = page.Run.Completeness
	return page, nil
}

// Audit authentication covers the canonical event schema. Unknown top-level
// fields, case aliases and duplicate keys cannot be silently discarded before
// authenticating. Nested metrics remain signed, but ambiguous JSON is rejected.
func decodeReplayEvent(data []byte) (metrics.Event, error) {
	var event metrics.Event
	check := json.NewDecoder(bytes.NewReader(data))
	check.UseNumber()
	if err := replayJSONValue(check, 0); err != nil {
		return event, err
	}
	if _, err := check.Token(); err != io.EOF {
		return event, errors.New("unexpected trailing JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		return event, err
	}
	return event, nil
}
func replayJSONValue(d *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting limit")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		keys := map[string]bool{}
		for d.More() {
			keyToken, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || keys[key] {
				return errors.New("duplicate JSON key")
			}
			keys[key] = true
			if depth == 0 {
				switch key {
				case "timestamp", "type", "trace_id", "file_id", "file_version", "assignment_id", "receipt_id", "ground_truth", "session_id", "chunk_index", "attempt", "agent_id", "status", "reason", "duration_ms", "bytes", "metrics", "previous_event_hash", "event_hash", "audit_mac":
				default:
					return errors.New("unknown event field")
				}
			}
			if err := replayJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("invalid JSON object")
		}
	case '[':
		for d.More() {
			if err := replayJSONValue(d, depth+1); err != nil {
				return err
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("invalid JSON array")
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	return nil
}

func replayFileIndex(files []ConsoleReplayFile, id string) int {
	for i, f := range files {
		if f.TaskID == id {
			return i
		}
	}
	return 0
}
func replayKind(s string) bool {
	switch s {
	case "allocation", "verified", "rejection", "unsuccessful", "resume", "timeout", "decision", "lifecycle", "observation":
		return true
	}
	return false
}
func replayCode(s string) string {
	if s == "" {
		return "unknown"
	}
	for _, code := range []string{"receiver_receipt_verified", "timeout", "lease_timeout", "hash_mismatch", "invalid_hmac", "aead_authentication_failed", "invalid_merkle_proof", "invalid_agent_identity", "invalid_or_expired_capability", "write_failed", "receiver_storage_failure", "network_failure", "receiver_unavailable", "retry_budget_exhausted", "duplicate_result"} {
		if s == code {
			return s
		}
	}
	if v := decisionCode(s); v != "unknown" && v != "" {
		return v
	}
	return "unknown"
}
func replayProjection(e metrics.Event, task string, seq int, first time.Time) ConsoleReplayEvent {
	v := ConsoleReplayEvent{Sequence: seq, Timestamp: e.Timestamp, OffsetMS: e.Timestamp.Sub(first).Milliseconds(), Type: "observation", Kind: "observation", TaskID: task, AgentID: consoleID(e.AgentID), Attempt: e.Attempt, Status: consoleState(e.Status), Reason: replayCode(e.Reason), Evidence: "coordinator_authenticated_observation", SourceClassification: "unknown"}
	switch e.Type {
	case "task_published":
		v.Type = e.Type
		v.Kind = "allocation"
	case "scheduler_suppressed":
		v.Type = e.Type
		v.Kind = "decision"
	case "batch_result":
		v.Type = e.Type
		verified, verificationKnown := e.Metrics["verified_transition"].(bool)
		verdict, _ := e.Metrics["receipt_verification_verdict"].(string)
		if verified {
			v.Kind = "verified"
			v.Status = "completed"
		} else if verdict == "authenticated_rejected" {
			v.Kind = "rejection"
			v.Status = "rejected"
			reason, _ := e.Metrics["receipt_reason_code"].(string)
			v.Reason = replayCode(reason)
			v.AgentID = ""
			var provenance scheduler.ResultProvenance
			data, _ := json.Marshal(e.Metrics["result_provenance"])
			if json.Unmarshal(data, &provenance) == nil {
				if provenance.Classification == "authenticated_integrity_failure" && provenance.ContentAuthenticated && provenance.ResultAuthenticated && provenance.AssignmentBound && provenance.AgentID == e.AgentID {
					v.SourceClassification = provenance.Classification
					v.AgentID = consoleID(provenance.AgentID)
				} else if provenance.Classification == "unknown_rejection_source" {
					v.SourceClassification = provenance.Classification
				}
			}
		} else if verificationKnown {
			v.Kind = "unsuccessful"
			if v.Reason == "receiver_receipt_verified" {
				v.Reason = "unknown"
			}
		} else {
			// Older logs omit the transition predicate. Neither a failure nor
			// a verified completion can be inferred from the post-result state.
			v.Kind = "observation"
			if v.Reason == "receiver_receipt_verified" {
				v.Reason = "unknown"
			}
		}
	case "lease_timeout":
		v.Type = e.Type
		v.Kind = "timeout"
	case "batch_started":
		v.Type = e.Type
		v.Kind = "lifecycle"
		resume, _ := e.Metrics["resume"].(bool)
		if resume {
			v.Kind = "resume"
		}
	case "batch_reconciled":
		v.Type = e.Type
		v.Kind = "lifecycle"
		resume, _ := e.Metrics["resume"].(bool)
		if resume {
			v.Kind = "resume"
		}
	case "coordinator_resumed", "session_resumed":
		v.Type = e.Type
		v.Kind = "resume"
	case "receiver_confirmation":
		v.Type = e.Type
		switch e.Status {
		case "started", "verified", "unconfirmed":
			v.Status = e.Status
		}
	case "batch_completed", "agent_state_transition", "agent_quarantined", "agent_revocation_enforced", "agent_control_incompatible":
		v.Type = e.Type
		v.Kind = "lifecycle"
	}
	if task != "" && (e.Type == "task_published" || e.Type == "batch_result" || e.Type == "lease_timeout" || e.Type == "scheduler_suppressed") {
		index := e.ChunkIndex
		v.ChunkIndex = &index
	}
	if e.Type == "task_published" || e.Type == "scheduler_suppressed" {
		if raw, ok := e.Metrics["causal_trace"]; ok {
			data, _ := json.Marshal(raw)
			var trace scheduler.CausalDecisionTrace
			if json.Unmarshal(data, &trace) == nil {
				view := eventView(e)
				view.Decision = &trace
				if reason, ok := e.Metrics["reason"].(string); ok {
					view.Details["decision_reason"] = reason
				}
				if d, ok := consoleDecision(view); ok {
					v.Decision = &d
					v.Reason = d.Reason
				}
			}
		}
	}
	return v
}

func (c *ReplayCatalog) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	clear(c.opts.Secret)
}

// Paths are supplied only in ReplayOptions. This check is also used by the
// HTTP route to prevent unexpected query parameters from becoming extensions.
func replayQueryKeys(query map[string][]string) bool {
	for k, v := range query {
		if len(v) != 1 {
			return false
		}
		switch k {
		case "cursor", "task", "kind", "digest":
		default:
			return false
		}
	}
	return true
}
