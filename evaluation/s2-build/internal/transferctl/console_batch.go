package transferctl

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/receiver"
)

type BatchMonitorOptions struct {
	Options
	StateRoot, ControlTokenFile string
	Security                    batch.SecurityOptions
}
type BatchMonitor struct {
	mu            sync.RWMutex
	refreshMu     sync.Mutex
	plan          *batch.Plan
	control       *batch.ControlStore
	files         []*Monitor
	global        *Monitor
	snapshot      ConsoleStatus
	previous      time.Time
	previousBytes map[string]int64
}

func NewBatchMonitor(o BatchMonitorOptions, key []byte) (*BatchMonitor, error) {
	p, err := batch.Load(o.StateRoot, key, o.Security)
	if err != nil {
		return nil, err
	}
	token, err := batch.LoadControlToken(o.ControlTokenFile, false)
	if err != nil {
		return nil, err
	}
	control, err := batch.OpenControl(o.StateRoot, p, token)
	if err != nil {
		return nil, err
	}
	mon := &BatchMonitor{plan: p, control: control, previousBytes: map[string]int64{}}
	for _, e := range p.Entries {
		m, err := batch.LoadFile(o.StateRoot, e, key)
		if err != nil {
			return nil, err
		}
		opts := o.Options
		opts.Secret = string(key)
		opts.SecretFile = ""
		opts.ManifestPath = ""
		opts.EventsPath = ""
		opts.EvidencePath = ""
		opts.CheckpointPath = filepath.Join(o.StateRoot, "files", e.TaskID, "coordinator.checkpoint.json")
		if opts.ReceiverURL != "" {
			opts.ReceiverURL = strings.TrimRight(opts.ReceiverURL, "/") + "/files/" + e.TaskID
		}
		f, err := NewMonitor(opts)
		if err != nil {
			return nil, err
		}
		f.manifest = m
		f.statusValidator = func(s receiver.SessionStatus) error { return batch.ValidateFileStatus(s, m, key, false) }
		f.statusLoader = func(ctx context.Context) (receiver.SessionStatus, error) {
			return batch.FetchVerifiedFileStatus(ctx, f.client, o.ReceiverURL, p, e, m, key)
		}
		mon.files = append(mon.files, f)
	}
	opts := o.Options
	opts.Secret = string(key)
	opts.SecretFile = ""
	opts.ReceiverURL = ""
	opts.ManifestPath = ""
	opts.EvidencePath = ""
	opts.EventsPath = filepath.Join(o.StateRoot, "events.jsonl")
	opts.CheckpointPath = filepath.Join(o.StateRoot, "security.checkpoint.json")
	mon.global, err = NewMonitor(opts)
	if err != nil {
		return nil, err
	}
	mon.global.checkpointValidator = func(v checkpointEnvelope) error {
		if v.Version < 5 || v.FileID != "batch-"+p.BatchID || v.SessionID != p.BatchID || v.ManifestDigest != p.Digest() {
			return errors.New("batch checkpoint identity mismatch")
		}
		return nil
	}
	mon.snapshot = ConsoleStatus{ConnectionState: Disconnected, Files: []ConsoleFile{}, Agents: []ConsoleAgent{}, Events: []ConsoleEvent{}, Decisions: []ConsoleDecision{}, Batch: ConsoleBatch{ID: p.BatchID, State: "disconnected", TotalFiles: len(p.Entries)}}
	return mon, nil
}
func (m *BatchMonitor) Snapshot() ConsoleStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, _ := json.Marshal(m.snapshot)
	var v ConsoleStatus
	_ = json.Unmarshal(data, &v)
	return v
}
func (m *BatchMonitor) Command(task, action string, generation uint64) (batch.ControlState, error) {
	return m.control.Command(task, action, generation, time.Now().UTC())
}
func (m *BatchMonitor) Refresh(ctx context.Context) ConsoleStatus {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	now := time.Now().UTC()
	control, controlErr := m.control.Snapshot()
	global := m.global.Refresh(ctx)
	snaps := make([]Snapshot, len(m.files))
	var wg sync.WaitGroup
	gate := make(chan struct{}, 8)
	for i, f := range m.files {
		wg.Add(1)
		go func(i int, f *Monitor) {
			defer wg.Done()
			select {
			case gate <- struct{}{}:
				defer func() { <-gate }()
			case <-ctx.Done():
				return
			}
			snaps[i] = f.Refresh(ctx)
		}(i, f)
	}
	wg.Wait()
	v := ConsoleStatus{GeneratedAt: now, ConnectionState: Connected, Authenticated: controlErr == nil, Files: []ConsoleFile{}, Agents: []ConsoleAgent{}, Events: []ConsoleEvent{}, Decisions: []ConsoleDecision{}, Batch: ConsoleBatch{ID: m.plan.BatchID, TotalFiles: len(m.plan.Entries)}}
	connected := controlErr == nil && control.Connected(time.Now().UTC())
	if !connected {
		v.ConnectionState = Disconnected
	}
	if controlErr == nil {
		v.Batch.State = control.Batch.Phase
		v.Batch.Desired = control.Batch.Desired
		v.Batch.Generation = control.Generation
		v.Batch.InFlight = control.InFlight("")
		v.Batch.Reason = consoleReason(control.Batch.Reason)
		v.Batch.CanPause, v.Batch.CanResume, v.Batch.CanCancel = controlActions(control.Batch, connected)
	} else {
		v.Batch.State = "disconnected"
		v.Batch.Reason = "control_authentication_failed"
	}
	elapsed := now.Sub(m.previous).Seconds()
	newBytes := map[string]int64{}
	for i, e := range m.plan.Entries {
		s := snaps[i]
		f := ConsoleFile{TaskID: e.TaskID, Name: e.RelativePath, TotalBytes: e.Size, TotalChunks: s.Overview.TotalChunks, CompletedChunks: s.Overview.CompletedChunks, VerifiedBytes: min(s.Overview.VerifiedBytes, e.Size), Progress: s.Overview.Progress, FinalVerified: s.Overview.FinalVerified, Retries: s.Overview.Retries}
		newBytes[e.TaskID] = f.VerifiedBytes
		if s.Sources["receiver"].State != Connected {
			f.FinalVerified = false
		}
		if s.Sources["receiver"].State != Connected {
			v.Authenticated = false
			if v.ConnectionState == Connected {
				v.ConnectionState = s.Sources["receiver"].State
			}
		}
		if controlErr == nil {
			t := control.Tasks[e.TaskID]
			f.State = t.Phase
			f.Desired = t.Desired
			f.Generation = control.Generation
			f.InFlight = control.InFlight(e.TaskID)
			f.CanPause, f.CanResume, f.CanCancel = controlActions(t, connected && control.Batch.Phase != "completed")
			f.RetryReason = consoleReason(t.Reason)
		} else {
			f.State = "disconnected"
		}
		if elapsed > 0 && !m.previous.IsZero() {
			f.ThroughputMbps = float64(max(int64(0), f.VerifiedBytes-m.previousBytes[e.TaskID])) * 8 / 1e6 / elapsed
		}
		if f.FinalVerified {
			v.Batch.CompletedFiles++
		}
		v.Batch.VerifiedBytes += f.VerifiedBytes
		v.Batch.TotalBytes += e.Size
		v.Batch.ThroughputMbps += f.ThroughputMbps
		v.Files = append(v.Files, f)
	}
	if v.Batch.TotalBytes > 0 {
		v.Batch.Progress = float64(v.Batch.VerifiedBytes) / float64(v.Batch.TotalBytes)
	} else if v.Batch.CompletedFiles == v.Batch.TotalFiles {
		v.Batch.Progress = 1
	}
	if global.Overview.CheckpointAuthenticated {
		for _, a := range global.Agents {
			state := consoleState(string(a.State))
			if a.LastReason == "task_dedup_done_unsupported" {
				state = "incompatible"
			}
			v.Agents = append(v.Agents, ConsoleAgent{ID: ShortID(a.ID), State: state, Registered: a.Registered, Revoked: a.Revoked, SecurityTrust: a.SecurityTrust, OperationalReliability: a.OperationalTrust, InFlight: a.InFlight, Capacity: a.Capacity, Completed: a.Completed, Timeouts: a.Timeouts})
		}
	}
	if global.Sources["events"].State == Connected {
		v.DecisionsCurrent = true
		for _, e := range global.Decisions {
			knownTask := false
			for _, entry := range m.plan.Entries {
				if e.TaskID == entry.TaskID {
					knownTask = true
					break
				}
			}
			if knownTask {
				if d, ok := consoleDecision(e); ok {
					v.Decisions = append(v.Decisions, d)
				}
			}
		}
		for _, e := range global.Events {
			task := ""
			for _, entry := range m.plan.Entries {
				if entry.TaskID == e.TaskID {
					task = e.TaskID
					break
				}
			}
			reason := consoleReason(e.Reason)
			v.Events = append(v.Events, ConsoleEvent{Timestamp: e.Timestamp, Type: consoleEventType(e.Type), TaskID: task, AgentID: ShortID(e.AgentID), Status: consoleState(e.Status), Reason: reason, ChunkIndex: e.ChunkIndex})
			if task != "" && reason != "" && reason != "receiver_receipt_verified" {
				for i := range v.Files {
					if v.Files[i].TaskID == task {
						v.Files[i].RetryReason = reason
					}
				}
			}
		}
	}
	if controlErr == nil {
		for _, e := range control.Events {
			v.Events = append(v.Events, ConsoleEvent{Timestamp: e.Timestamp, Type: e.Type, TaskID: e.TaskID, Status: e.State, ChunkIndex: -1})
		}
	}
	sort.SliceStable(v.Events, func(i, j int) bool { return v.Events[i].Timestamp.Before(v.Events[j].Timestamp) })
	if len(v.Events) > 200 {
		v.Events = v.Events[len(v.Events)-200:]
	}
	if !v.Authenticated || !connected {
		v.Batch.CanPause = false
		v.Batch.CanResume = false
		v.Batch.CanCancel = false
		for i := range v.Files {
			v.Files[i].CanPause = false
			v.Files[i].CanResume = false
			v.Files[i].CanCancel = false
		}
	}
	m.previous = now
	m.previousBytes = newBytes
	m.mu.Lock()
	m.snapshot = v
	m.mu.Unlock()
	return v
}
func controlActions(t batch.TaskControl, connected bool) (bool, bool, bool) {
	if !connected || t.Phase == "completed" {
		return false, false, false
	}
	return t.Desired == "running" && t.Phase != "failed", t.Desired != "running" || t.Phase == "failed", t.Desired != "cancelled"
}
func consoleState(s string) string {
	switch s {
	case "running", "draining", "paused", "cancelling", "cancelled", "completed", "failed", "pending", "in_progress", "rejected", "healthy", "probation", "quarantined", "cooldown", "revoked", "eligible", "unavailable":
		return s
	}
	return "unknown"
}
func consoleReason(s string) string {
	for _, code := range []string{"task_dedup_done_unsupported", "receiver_storage_failure", "write_failed", "retry_budget_exhausted", "completion_verification_failed", "receiver_receipt_verified", "timeout", "invalid_hmac", "hash_mismatch", "aead_authentication_failed", "invalid_merkle_proof", "invalid_agent_identity", "invalid_or_expired_capability", "network_failure", "receiver_unavailable", "control_authentication_failed"} {
		if strings.Contains(s, code) {
			return code
		}
	}
	if s != "" {
		return "verification_or_transport_failure"
	}
	return ""
}
func consoleEventType(s string) string {
	switch s {
	case "agent_control_incompatible", "batch_started", "batch_completed", "batch_result", "task_published", "scheduler_suppressed", "agent_heartbeat", "agent_state_transition", "agent_quarantined", "agent_revocation_enforced", "lease_timeout", "coordinator_resumed", "receiver_completed":
		return s
	}
	return "event"
}
