package batch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

type RunOptions struct {
	StateRoot, SenderURL, ReceiverURL string
	Resume                            bool
	NATS                              natsutil.Config
	Client                            *http.Client
	QoS                               qos.Config
	SchedulerConfig                   scheduler.Config
	MaxAttempts                       int
	Timeout, Tick, HeartbeatTTL       time.Duration
	HeartbeatKeys                     map[string][]byte
	RequireAuthenticatedHeartbeats    bool
	Security                          SecurityOptions
	ControlTokenFile                  string
}
type Progress struct {
	Version    int            `json:"version"`
	BatchID    string         `json:"batch_id"`
	PlanDigest string         `json:"plan_digest"`
	UpdatedAt  time.Time      `json:"updated_at"`
	Files      []FileProgress `json:"files"`
	MAC        string         `json:"mac"`
}
type FileProgress struct {
	TaskID        string `json:"task_id"`
	RelativePath  string `json:"relative_path"`
	Completed     int    `json:"completed"`
	Rejected      int    `json:"rejected"`
	Failed        int    `json:"failed"`
	Total         int    `json:"total_chunks"`
	FinalVerified bool   `json:"final_verified"`
}
type CompletedFile struct {
	Entry          Entry                  `json:"entry"`
	Committed      bool                   `json:"committed"`
	ReceiverStatus receiver.SessionStatus `json:"receiver_status"`
	Verification   *FileVerificationProof `json:"verification,omitempty"`
}
type CompletionReceipt struct {
	Version             int               `json:"version"`
	BatchID             string            `json:"batch_id"`
	PlanDigest          string            `json:"plan_digest"`
	CreatedAt           time.Time         `json:"created_at"`
	Files               []CompletedFile   `json:"files"`
	MAC                 string            `json:"mac"`
	ReceiverAttestation *BatchAttestation `json:"receiver_attestation,omitempty"`
}
type fileRun struct {
	Entry            Entry
	Manifest         *manifest.Manifest
	State            *scheduler.State
	Expiry           time.Time
	DueCursor        int
	NeedsRecovery    bool
	NeedsRetryBudget bool
}
type activePermit struct {
	Permit  qos.Permit
	AgentID string
	Attempt int
	Started time.Time
}

func Run(ctx context.Context, o RunOptions, secret []byte) (*CompletionReceipt, error) {
	p, err := Load(o.StateRoot, secret, o.Security)
	if err != nil {
		return nil, err
	}
	if time.Now().After(p.ExpiresAt) {
		return nil, errors.New("batch expired")
	}
	unlock, err := lockRole(o.StateRoot, "run")
	if err != nil {
		return nil, err
	}
	defer unlock()
	runtime, err := NewSecurityRuntime(p, o.Security)
	if err != nil {
		return nil, err
	}
	if err = runtime.ValidateIssuer(); err != nil {
		return nil, err
	}
	var control *ControlStore
	var owner string
	var controlState ControlState
	if o.ControlTokenFile != "" {
		if o.Security.AgentKeys == nil {
			return nil, errors.New("console control requires a trusted Agent Ed25519 keyring and signed Agents")
		}
		token, e := LoadControlToken(o.ControlTokenFile, true)
		if e != nil {
			return nil, e
		}
		control, e = OpenControl(o.StateRoot, p, token)
		if e != nil {
			return nil, e
		}
		owner, controlState, e = control.Attach(time.Now().UTC())
		if e != nil {
			return nil, e
		}
		defer control.Detach(owner)
	} else if _, e := os.Stat(filepath.Join(o.StateRoot, "control.json")); e == nil {
		return nil, errors.New("saved console controls require --control-token-file on resume; cannot bypass persisted pause or cancellation")
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if err := validEndpoint(o.SenderURL); err != nil {
		return nil, err
	}
	if err := validEndpoint(o.ReceiverURL); err != nil {
		return nil, err
	}
	if control != nil && controlState.Batch.Phase == "completed" {
		if !o.Resume {
			return nil, errors.New("batch already completed; use run --resume for fresh verification or verify for historical verification")
		}
		completeFiles := make([]*fileRun, 0, len(p.Entries))
		for _, e := range p.Entries {
			m, e2 := LoadFile(o.StateRoot, e, secret)
			if e2 != nil {
				return nil, e2
			}
			completeFiles = append(completeFiles, &fileRun{Entry: e, Manifest: m})
		}
		receipt, e := buildCompletion(ctx, o, p, completeFiles, secret, nil)
		if e != nil {
			return nil, fmt.Errorf("completed batch content changed or is unavailable; prepare a new incremental snapshot: %w", e)
		}
		if e = storageutil.WriteJSON(filepath.Join(o.StateRoot, "receipt.json"), ".receipt-", receipt); e != nil {
			return nil, e
		}
		return receipt, nil
	}
	if o.MaxAttempts == 0 {
		o.MaxAttempts = 3
	}
	if o.MaxAttempts < 1 {
		return nil, errors.New("max-attempts must be positive")
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Tick <= 0 {
		o.Tick = 100 * time.Millisecond
	}
	if o.HeartbeatTTL <= 0 {
		o.HeartbeatTTL = 5 * time.Second
	}
	if o.SchedulerConfig.PolicyVersion == "" {
		o.SchedulerConfig = scheduler.DefaultConfig()
	}
	o.SchedulerConfig, err = runtime.ConfigureConfig(o.SchedulerConfig)
	if err != nil {
		return nil, err
	}
	if err := o.SchedulerConfig.Validate(); err != nil {
		return nil, err
	}
	if p.Version == Version && (o.SchedulerConfig.RequireProvenance || o.SchedulerConfig.EnableDiversityScheduling || o.SchedulerConfig.EnableAuthenticatedRepeatGate) {
		return nil, errors.New("advanced provenance, repeat-gate and placement configuration is unsupported by the v2 batch runner")
	}
	ctl, err := qos.New(o.QoS)
	if err != nil {
		return nil, err
	}
	if o.QoS.AdaptiveNetwork && p.Version != SecureVersion && !o.RequireAuthenticatedHeartbeats {
		return nil, errors.New("network adaptation requires authenticated Agent heartbeats")
	}
	if control != nil {
		control.maxInFlight = ctl.Snapshot().Window
	}
	var files []*fileRun
	bySession := map[string]*fileRun{}
	byTaskID := map[string]*fileRun{}
	global := scheduler.NewStateWithConfig(0, o.MaxAttempts, o.Timeout, o.SchedulerConfig)
	if p.Version == Version {
		if err := global.SetPolicy(scheduler.PolicyDualTrustAdaptive); err != nil {
			return nil, err
		}
	}
	if o.RequireAuthenticatedHeartbeats && len(o.HeartbeatKeys) == 0 {
		return nil, errors.New("authenticated heartbeats require a nonempty heartbeat keyring")
	}
	hadGlobal := false
	globalPath := filepath.Join(o.StateRoot, "security.checkpoint.json")
	if o.Resume {
		if _, err := os.Stat(globalPath); err == nil {
			hadGlobal = true
			global, err = scheduler.LoadCheckpointWithMetadata(globalPath, "batch-"+p.BatchID, p.BatchID, scheduler.CheckpointMetadata{ManifestDigest: p.Digest(), AuthKey: secret})
			if err != nil {
				return nil, err
			}
			if global.Config.Digest() != o.SchedulerConfig.Digest() {
				return nil, errors.New("resume cannot change batch security configuration")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if _, err := os.Stat(globalPath); err == nil {
		return nil, errors.New("batch was previously started; use --resume")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, stats := range global.Agents {
		stats.ActiveAssignments = 0
		stats.Registered = false
	}
	if p.Version == SecureVersion {
		global.EvidenceKeyring = o.Security.AgentKeys
		global.ReceiverEvidenceKeyring = o.Security.ReceiverEvidenceKeys
		if err := global.SetPolicy(scheduler.PolicyDualTrustProvenanceV2); err != nil {
			return nil, err
		}
	}
	for _, e := range p.Entries {
		m, err := LoadFile(o.StateRoot, e, secret)
		if err != nil {
			return nil, err
		}
		s := scheduler.NewStateWithConfig(m.TotalChunks, o.MaxAttempts, o.Timeout, o.SchedulerConfig)
		cp, err := SafeJoin(o.StateRoot, "files/"+e.TaskID+"/coordinator.checkpoint.json")
		if err != nil {
			return nil, err
		}
		if o.Resume {
			if _, err := os.Stat(cp); err == nil {
				if !hadGlobal {
					return nil, errors.New("batch global security checkpoint missing; cannot reset shared Agent trust on resume")
				}
				s, err = scheduler.LoadCheckpointWithMetadata(cp, m.FileID, m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: e.ManifestDigest, AuthKey: secret})
				if err != nil {
					return nil, err
				}
				if s.Config.Digest() != o.SchedulerConfig.Digest() {
					return nil, errors.New("resume cannot change file security configuration")
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		}
		if len(s.Chunks) != m.TotalChunks {
			return nil, errors.New("checkpoint chunk set does not match manifest")
		}
		if control != nil {
			for _, r := range controlState.Reservations {
				if r.TaskID == e.TaskID && r.Task != nil {
					ch := s.Chunks[r.ChunkIndex]
					if ch == nil {
						return nil, errors.New("reservation chunk not in manifest")
					}
					ch.Attempt = max(ch.Attempt, r.Attempt)
				}
			}
		}
		for i := 0; i < m.TotalChunks; i++ {
			if s.Chunks[i] == nil || s.Chunks[i].Index != i {
				return nil, errors.New("checkpoint chunk indices do not match manifest")
			}
		}
		s.Agents = global.Agents
		s.NetworkFailures = global.NetworkFailures
		s.SharedNetworkDegraded = global.SharedNetworkDegraded
		s.NetworkFailureRate = global.NetworkFailureRate
		if err := runtime.ConfigureState(s, m); err != nil {
			return nil, err
		}
		s.ConfigurePlacement(m)
		recovered, err := fetchStatus(ctx, o.Client, o.ReceiverURL, e)
		if err != nil {
			return nil, fmt.Errorf("receiver %s: %w", e.RelativePath, err)
		}
		reused, err := verifyFreshStatus(p, e, recovered, secret)
		if err != nil {
			return nil, err
		}
		if control != nil && o.Resume && controlState.Tasks[e.TaskID].Phase == "completed" && !recovered.FinalFileVerified && controlState.Batch.Phase == "running" && controlState.Batch.Desired == "running" {
			if err = ValidateFileStatusWithReuse(recovered.SessionStatus, m, secret, false, reused); err != nil {
				return nil, err
			}
			if err = control.ReopenTaskForRecovery(owner, e.TaskID); err != nil {
				return nil, err
			}
			controlState, err = control.Pulse(owner, time.Now().UTC())
			if err != nil {
				return nil, err
			}
		}
		if err := reconcileFileState(s, m, recovered.SessionStatus, secret, o.MaxAttempts, time.Now().UTC(), reused); err != nil {
			return nil, fmt.Errorf("reconcile %s: %w", e.RelativePath, err)
		}
		concurrency := o.QoS.MaxInFlight
		if concurrency == 0 {
			for _, entry := range p.Entries {
				concurrency += entry.MaxInFlight
			}
			if concurrency < 1 {
				concurrency = 1
			}
		}
		payloadBytes := m.ChunkSize
		for _, ch := range m.Chunks {
			payloadBytes = max(payloadBytes, ch.Size)
		}
		lease, err := qos.LeaseBudget(o.Timeout, payloadBytes, o.QoS.RateBytesPerSecond, e.RateBytesPerSecond, concurrency)
		if err != nil {
			return nil, err
		}
		if err = runtime.ValidateLeaseBudget(lease); !s.FinalFileVerified && err != nil {
			return nil, err
		}
		s.LeaseTimeout = lease
		f := &fileRun{Entry: e, Manifest: m, State: s, Expiry: recovered.ExpiresAt}
		if control != nil {
			t := controlState.Tasks[e.TaskID]
			f.NeedsRecovery = t.Phase == "cancelled" || t.Phase == "failed" || (t.Phase == "completed" && !recovered.FinalFileVerified)
		}
		files = append(files, f)
		bySession[m.SessionID] = f
		byTaskID[e.TaskID] = f
		if err := ctl.Register(taskConfig(e)); err != nil {
			return nil, err
		}
	}
	qosCheckpoint := filepath.Join(o.StateRoot, "qos-network.checkpoint.json")
	if !o.QoS.AdaptiveNetwork {
		if _, e := os.Stat(qosCheckpoint); e == nil {
			return nil, errors.New("saved network feedback requires the original adaptive-network configuration on resume")
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	}
	if o.QoS.AdaptiveNetwork && o.Resume {
		if err = ctl.RestoreCheckpoint(qosCheckpoint, p.Digest(), secret); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if err := persist(p, files, global, o.StateRoot, secret); err != nil {
		return nil, err
	}
	recorder, err := transfermetrics.NewRecorderWithKey(filepath.Join(o.StateRoot, "events.jsonl"), secret)
	if err != nil {
		return nil, err
	}
	defer recorder.Close()
	decisionEvents := &decisionRecorder{}
	if err := recorder.Emit(transfermetrics.Event{Type: "batch_started", SessionID: p.BatchID, Metrics: map[string]any{"plan_digest": p.Digest(), "resume": o.Resume, "files": len(files)}}); err != nil {
		return nil, err
	}
	for _, f := range files {
		done, _, _ := f.State.Counts()
		if err := recorder.Emit(transfermetrics.Event{Type: "batch_reconciled", SessionID: f.Manifest.SessionID, FileID: f.Manifest.FileID, Reason: "receiver_snapshot_verified", Metrics: map[string]any{"task_id": f.Entry.TaskID, "resume": o.Resume, "verified_reconciled_chunks": done, "total_chunks": f.Manifest.TotalChunks, "final_verified": f.State.FinalFileVerified}}); err != nil {
			return nil, err
		}
	}
	nc, err := natsutil.Connect(o.NATS)
	if err != nil {
		return nil, err
	}
	defer nc.Close()
	results := make(chan protocol.ChunkResult, 4096)
	heartbeats := make(chan protocol.AgentHeartbeat, 1024)
	doneAcks := make(chan taskack.DoneAck, 1024)
	ackReplay := identity.NewReplayVerifier(taskack.MaxAge, 100000)
	if control != nil {
		ackSub, e := nc.Subscribe(taskack.Subject, func(msg *nats.Msg) {
			if isPreflightResponse(msg.Data) {
				return
			}
			if len(msg.Data) > taskack.MaxEncodedBytes {
				return
			}
			var ack taskack.DoneAck
			if json.Unmarshal(msg.Data, &ack) != nil {
				return
			}
			select {
			case doneAcks <- ack:
			case <-ctx.Done():
			}
		})
		if e != nil {
			return nil, e
		}
		defer ackSub.Unsubscribe()
	}
	sub, err := nc.Subscribe(protocol.SubjectChunkResults, func(msg *nats.Msg) {
		if isPreflightResponse(msg.Data) {
			return
		}
		var r protocol.ChunkResult
		if json.Unmarshal(msg.Data, &r) != nil {
			return
		}
		select {
		case results <- r:
		case <-ctx.Done():
		}
	})
	if err != nil {
		return nil, err
	}
	defer sub.Unsubscribe()
	hb, err := nc.Subscribe(protocol.SubjectAgentHeartbeat, func(msg *nats.Msg) {
		var h protocol.AgentHeartbeat
		if json.Unmarshal(msg.Data, &h) != nil || h.AgentID == "" {
			return
		}
		select {
		case heartbeats <- h:
		case <-ctx.Done():
		}
	})
	if err != nil {
		return nil, err
	}
	defer hb.Unsubscribe()
	if err := nc.Flush(); err != nil {
		return nil, err
	}
	permits := map[string]activePermit{}
	heartbeatSeen := map[string]time.Time{}
	incompatibleSeen := map[string]bool{}
	release := func(f *fileRun, index int, failed, observe bool, failure qos.FailureKind) {
		key := permitKey(f.Entry.TaskID, index)
		if active, ok := permits[key]; ok {
			if observe {
				ch := f.State.Chunks[index]
				ctl.Complete(active.Permit, qos.Sample{Bytes: active.Permit.Bytes, Duration: time.Since(active.Started), Failed: failed, Verified: !failed && ch != nil && ch.State == scheduler.StateCompleted && ch.ReceiptVerified, AgentID: active.AgentID, ObservedAt: time.Now().UTC(), Failure: failure})
			} else {
				ctl.Release(active.Permit)
			}
			delete(permits, key)
		}
	}
	defer func() {
		for _, permit := range permits {
			ctl.Release(permit.Permit)
		}
	}()
	ticker := time.NewTicker(o.Tick)
	defer ticker.Stop()
	lastReplayed := map[string]time.Time{}
	lastQoSPersist := time.Time{}
	storageTiming := runStorageTiming{}
	for {
		now := time.Now().UTC()
		if o.QoS.AdaptiveNetwork && (lastQoSPersist.IsZero() || now.Sub(lastQoSPersist) >= time.Second) {
			if err = ctl.SaveCheckpoint(qosCheckpoint, p.Digest(), secret); err != nil {
				return nil, err
			}
			lastQoSPersist = now
		}
		if control != nil {
			ctl.SetPaused(controlState.Batch.Desired != "running", now)
			control.maxInFlight = ctl.Snapshot().Window
			started := time.Now()
			controlState, err = control.Pulse(owner, now)
			storageTiming.ControlPulse += time.Since(started).Microseconds()
			if err != nil {
				return nil, err
			}
			ids := make([]string, 0, len(controlState.Reservations))
			for id := range controlState.Reservations {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			replayed := 0
			for _, id := range ids {
				r := controlState.Reservations[id]
				stats := global.Agents[r.AgentID]
				if r.Task == nil || stats == nil || !stats.Registered || !supportsTaskDone(stats.Capabilities) || now.Sub(stats.LastSeen) > o.HeartbeatTTL || now.Sub(lastReplayed[id]) < 2*time.Second {
					continue
				}
				data, e := json.Marshal(r.Task)
				if e != nil {
					return nil, e
				}
				if e = nc.Publish(protocol.TargetedTaskSubject(r.AgentID), data); e != nil {
					return nil, e
				}
				lastReplayed[id] = now
				replayed++
				if replayed >= 16 {
					break
				}
			}
		}
		var candidates []qos.Candidate
		terminal := true
		for _, f := range files {
			if control != nil {
				t := controlState.Tasks[f.Entry.TaskID]
				if t.Phase == "cancelled" || t.Phase == "failed" || controlState.Batch.Phase == "cancelled" || controlState.Batch.Phase == "failed" {
					f.NeedsRecovery = true
					f.NeedsRetryBudget = true
				}
				if t.Phase == "paused" || t.Phase == "draining" || t.Phase == "cancelling" {
					f.NeedsRecovery = true
				}
				if f.NeedsRecovery && controlState.InFlight(f.Entry.TaskID) == 0 && !fileHasPermits(permits, f.Entry.TaskID) && (controlState.Allows(f.Entry.TaskID) || (t.Phase == "completed" && t.Desired == "running" && controlState.Batch.Desired == "running" && controlState.Batch.Phase == "running")) {
					snap, e := fetchStatus(ctx, o.Client, o.ReceiverURL, f.Entry)
					if e != nil {
						return nil, e
					}
					reused, e := verifyFreshStatus(p, f.Entry, snap, secret)
					if e != nil {
						return nil, e
					}
					if t.Phase == "completed" && !snap.FinalFileVerified {
						if e = ValidateFileStatusWithReuse(snap.SessionStatus, f.Manifest, secret, false, reused); e != nil {
							return nil, e
						}
						if e = control.ReopenTaskForRecovery(owner, f.Entry.TaskID); errors.Is(e, ErrControlConflict) {
							continue
						}
						if e != nil {
							return nil, e
						}
					}
					budget := 0
					if f.NeedsRetryBudget {
						budget = o.MaxAttempts
					}
					if e = reconcileFileState(f.State, f.Manifest, snap.SessionStatus, secret, budget, now, reused); e != nil {
						return nil, e
					}
					f.NeedsRecovery = false
					f.NeedsRetryBudget = false
					if e = persistChanged(p, files, global, o.StateRoot, secret, f); e != nil {
						return nil, e
					}
					done, _, _ := f.State.Counts()
					if e = recorder.Emit(transfermetrics.Event{Type: "batch_reconciled", SessionID: f.Manifest.SessionID, FileID: f.Manifest.FileID, Reason: "receiver_snapshot_verified", Metrics: map[string]any{"task_id": f.Entry.TaskID, "resume": true, "verified_reconciled_chunks": done, "total_chunks": f.Manifest.TotalChunks, "final_verified": f.State.FinalFileVerified}}); e != nil {
						return nil, e
					}
				}
			}
			leaseExpired := false
			var expiredEvents []transfermetrics.Event
			for i, ch := range f.State.Chunks {
				if ch.State == scheduler.StateInProgress && !now.Before(ch.LeaseDeadline) {
					expiredEvents = append(expiredEvents, transfermetrics.Event{Type: "lease_timeout", SessionID: f.Manifest.SessionID, FileID: f.Manifest.FileID, ChunkIndex: i, Attempt: ch.Attempt, AgentID: ch.AssignedAgent, Reason: "timeout", Metrics: map[string]any{"task_id": f.Entry.TaskID}})
					release(f, i, true, true, qos.FailureTransport)
					leaseExpired = true
				}
			}
			due := f.State.DueTasks(now)
			if f.Manifest.StorageProfile == manifest.StorageProfileErasureCoded {
				due = selectErasureDueTasks(f.Manifest, f.State, due)
			}
			if control != nil && !controlState.Allows(f.Entry.TaskID) {
				due = nil
			}
			if control != nil {
				eligible := due[:0]
				if !f.NeedsRecovery && controlState.InFlight("") < control.maxInFlight && controlState.InFlight(f.Entry.TaskID) < f.Entry.MaxInFlight {
					for _, i := range due {
						if !controlState.HasOutstanding(f.Entry.TaskID, i) {
							eligible = append(eligible, i)
						}
					}
				}
				due = eligible
			}
			syncNetwork(global, files, f.State)
			if leaseExpired {
				if err = persistChanged(p, files, global, o.StateRoot, secret, f); err != nil {
					return nil, err
				}
				for _, event := range expiredEvents {
					event.Status = string(f.State.Chunks[event.ChunkIndex].State)
					if err = recorder.Emit(event); err != nil {
						return nil, err
					}
				}
			}
			sort.Ints(due)
			limit := min(4, len(due))
			for offset := 0; offset < limit; offset++ {
				i := due[(f.DueCursor+offset)%len(due)]
				candidates = append(candidates, qos.Candidate{TaskID: f.Entry.TaskID, ChunkIndex: i, Bytes: f.Manifest.Chunks[i].Size})
			}
			if len(due) > 0 {
				f.DueCursor = (f.DueCursor + limit) % len(due)
			}
			if f.State.TerminalCount() < f.Manifest.TotalChunks {
				terminal = false
			}
			if control != nil && controlState.Allows(f.Entry.TaskID) && f.State.TerminalCount() == f.Manifest.TotalChunks && controlState.InFlight(f.Entry.TaskID) == 0 {
				_, _, failed := f.State.Counts()
				if failed > 0 {
					if e := control.Mark(owner, f.Entry.TaskID, "failed", "retry_budget_exhausted"); e != nil {
						return nil, e
					}
					f.NeedsRecovery = true
				} else if f.State.FinalFileVerified {
					confirmationStarted := time.Now()
					if e := emitReceiverConfirmation(recorder, p.BatchID, &f.Entry, "file_final_status", "started", time.Time{}); e != nil {
						return nil, e
					}
					snap, e := fetchStatus(ctx, o.Client, o.ReceiverURL, f.Entry)
					if e == nil {
						var reused bool
						reused, e = verifyFreshStatus(p, f.Entry, snap, secret)
						if e == nil {
							e = ValidateFileStatusWithReuse(snap.SessionStatus, f.Manifest, secret, true, reused)
						}
					}
					outcome := "unconfirmed"
					if e == nil {
						outcome = "verified"
					}
					if observationErr := emitReceiverConfirmation(recorder, p.BatchID, &f.Entry, "file_final_status", outcome, confirmationStarted); observationErr != nil {
						return nil, observationErr
					}
					if e == nil {
						e = control.CompleteTask(owner, f.Entry.TaskID)
					}
					if e != nil && !errors.Is(e, ErrControlConflict) {
						if e = control.Mark(owner, f.Entry.TaskID, "failed", "completion_verification_failed"); e != nil {
							return nil, e
						}
						f.NeedsRecovery = true
					}
				}
			}
		}
		if terminal {
			if control != nil {
				controlState, err = control.Pulse(owner, time.Now().UTC())
				if err != nil {
					return nil, err
				}
				if controlState.Batch.Desired == "running" && controlState.Batch.Phase == "running" && controlState.InFlight("") == 0 {
					failed := false
					intentionalStop := false
					for _, t := range controlState.Tasks {
						failed = failed || t.Phase == "failed"
						intentionalStop = intentionalStop || (t.Phase != "failed" && t.Desired != "running")
					}
					if failed && !intentionalStop {
						if err = control.Mark(owner, "", "failed", "retry_budget_exhausted"); err != nil {
							return nil, err
						}
						controlState, err = control.Pulse(owner, time.Now().UTC())
						if err != nil {
							return nil, err
						}
					}
				}
			}
			if control == nil || controlState.CanComplete() {
				confirmationStarted := time.Now()
				confirmationStage := "completion_verification"
				if e := emitReceiverConfirmation(recorder, p.BatchID, nil, confirmationStage, "started", time.Time{}); e != nil {
					return nil, e
				}
				receipt, e := buildCompletion(ctx, o, p, files, secret, recorder)
				outcome := "unconfirmed"
				if e == nil {
					outcome = "verified"
				}
				if observationErr := emitReceiverConfirmation(recorder, p.BatchID, nil, confirmationStage, outcome, confirmationStarted); observationErr != nil {
					return nil, observationErr
				}
				if e == nil {
					write := func() error {
						return storageutil.WriteJSON(filepath.Join(o.StateRoot, "receipt.json"), ".receipt-", receipt)
					}
					if control != nil {
						e = control.Finish(owner, write)
					} else {
						e = write()
					}
				}
				if e == nil {
					if e = recorder.Emit(transfermetrics.Event{Type: "batch_completed", SessionID: p.BatchID, Metrics: map[string]any{"plan_digest": p.Digest(), "files": len(files), "storage_timing_us": storageTiming}}); e != nil {
						return nil, e
					}
					if o.QoS.AdaptiveNetwork {
						if e = ctl.SaveCheckpoint(qosCheckpoint, p.Digest(), secret); e != nil {
							return nil, e
						}
					}
					return receipt, nil
				}
				if control == nil {
					return nil, e
				}
				if !errors.Is(e, ErrControlConflict) {
					if e = control.Mark(owner, "", "failed", "completion_verification_failed"); e != nil {
						return nil, e
					}
					for _, f := range files {
						f.NeedsRecovery = true
					}
				}
			}
		}
		// A denied target yields its permit, so another file can be scheduled.
		if control != nil {
			for id, stats := range global.Agents {
				stats.ActiveAssignments = controlState.AgentInFlight(id)
			}
		}
		admissionAttempts := min(64, len(candidates))
		for attempts := 0; attempts < admissionAttempts; attempts++ {
			grants := ctl.Next(now, candidates)
			if len(grants) == 0 {
				for _, c := range candidates {
					if reason := ctl.AdmissionReason(c.TaskID, c.Bytes, now); reason != "" && reason != "unknown" {
						if err = decisionEvents.suppressed(recorder, byTaskID[c.TaskID], c.ChunkIndex, now, reason, scheduler.CausalDecisionTrace{}); err != nil {
							return nil, err
						}
					}
				}
				break
			}
			permit := grants[0]
			f := byTaskID[permit.TaskID]
			for i, c := range candidates {
				if c.TaskID == permit.TaskID && c.ChunkIndex == permit.ChunkIndex {
					candidates = append(candidates[:i], candidates[i+1:]...)
					break
				}
			}
			f.State.RoundRobinAfter = global.RoundRobinAfter
			admission := func(id string) string {
				if !compatibleEvidenceMode(global.Agents[id].Capabilities, p.Security != nil && p.Security.RequireProvenanceV2) {
					return "agent_evidence_mode_incompatible"
				}
				if o.QoS.AdaptiveNetwork {
					return ctl.AgentAdmission(id, now)
				}
				return ""
			}
			agent, reason, targeted := f.State.SelectAgentForChunkWithAdmission(permit.ChunkIndex, permit.Bytes, now, o.HeartbeatTTL, admission)
			global.RoundRobinAfter = f.State.RoundRobinAfter
			if !targeted || agent == "" || reason == "fallback_no_healthy_agent" {
				ctl.Cancel(permit)
				decisionReason := reason
				if reason == "fallback_no_healthy_agent" {
					decisionReason = "fallback_suppressed"
				}
				if err = decisionEvents.suppressed(recorder, f, permit.ChunkIndex, now, decisionReason, f.State.LastDecisionTrace); err != nil {
					return nil, err
				}
				filtered := candidates[:0]
				for _, candidate := range candidates {
					if candidate.TaskID != permit.TaskID {
						filtered = append(filtered, candidate)
					}
				}
				candidates = filtered
				continue
			}
			if err = ctl.BindAgent(permit, agent, now); err != nil {
				ctl.Cancel(permit)
				return nil, err
			}
			expectedAttempt := f.State.Chunks[permit.ChunkIndex].Attempt + 1
			if err := runtime.ValidateLeaseBudget(f.State.LeaseTimeout); err != nil {
				ctl.Cancel(permit)
				return nil, err
			}
			task := makeTask(f, permit.ChunkIndex, expectedAttempt, agent, o.SenderURL, o.ReceiverURL, secret)
			if err := runtime.AuthorizeTask(f.State, f.Manifest, &task, now); err != nil {
				ctl.Cancel(permit)
				return nil, err
			}
			reservation := ""
			if control != nil {
				var admitted bool
				started := time.Now()
				reservation, admitted, controlState, err = control.reserveTask(owner, f.Entry.TaskID, task, now)
				storageTiming.ControlReserve += time.Since(started).Microseconds()
				if err != nil {
					ctl.Cancel(permit)
					return nil, err
				}
				if !admitted {
					ctl.Cancel(permit)
					if err = decisionEvents.suppressed(recorder, f, permit.ChunkIndex, now, "control_denied", f.State.LastDecisionTrace); err != nil {
						return nil, err
					}
					continue
				}
			}
			releaseReservation := func() {
				if control != nil {
					_ = control.Release(owner, reservation, time.Now().UTC())
				}
			}
			attempt, ok := f.State.MarkPublishedTo(permit.ChunkIndex, agent, now)
			if !ok || attempt != expectedAttempt {
				ctl.Cancel(permit)
				releaseReservation()
				continue
			}
			// Persist attempt identity before publishing; a crash can safely reconcile bytes.
			checkpointStarted := time.Now()
			if err := persistChanged(p, files, global, o.StateRoot, secret, f); err != nil {
				ctl.Cancel(permit)
				releaseReservation()
				return nil, err
			}
			storageTiming.PrepublishCheckpoint += time.Since(checkpointStarted).Microseconds()
			data, err := json.Marshal(task)
			if err != nil {
				ctl.Cancel(permit)
				releaseReservation()
				return nil, err
			}
			if err := nc.Publish(protocol.TargetedTaskSubject(agent), data); err != nil {
				ctl.Cancel(permit)
				// Publication can be uncertain after a transport error. Preserve the
				// exact intent for deduplicated replay and authenticated termination.
				return nil, err
			}
			permits[permitKey(f.Entry.TaskID, permit.ChunkIndex)] = activePermit{Permit: permit, AgentID: agent, Attempt: attempt, Started: now}
			eventStarted := time.Now()
			if err := recorder.Emit(transfermetrics.Event{Type: "task_published", SessionID: f.Manifest.SessionID, FileID: f.Manifest.FileID, ChunkIndex: permit.ChunkIndex, Attempt: attempt, AgentID: agent, Bytes: permit.Bytes, Metrics: map[string]any{"task_id": f.Entry.TaskID, "priority": f.Entry.Priority, "reason": reason, "causal_trace": f.State.LastDecisionTrace, "storage_timing_us": storageTiming}}); err != nil {
				return nil, err
			}
			storageTiming = runStorageTiming{AuditEvent: time.Since(eventStarted).Microseconds()}
		}
		select {
		case ack := <-doneAcks:
			if control == nil {
				continue
			}
			current, e := control.Snapshot()
			if e != nil {
				return nil, e
			}
			for id, r := range current.Reservations {
				if r.Task == nil || taskack.DigestTask(*r.Task) != ack.TaskDigest || r.AgentID != ack.AgentID {
					continue
				}
				public, e := o.Security.AgentKeys.PublicKey(ack.AgentID, ack.AgentKeyID, time.Now().UTC())
				if e != nil {
					break
				}
				if e = taskack.Verify(ack, *r.Task, o.HeartbeatKeys[ack.AgentID], public, time.Now().UTC()); e != nil {
					break
				}
				if e = ackReplay.ValidateTimestampAndNonce(ack.AgentID, ack.AgentKeyID, ack.RequestID, ack.TaskDigest, ack.ConfirmedAt, time.Now().UTC()); e != nil {
					break
				}
				started := time.Now()
				if e = control.Release(owner, id, time.Now().UTC()); e != nil {
					return nil, e
				}
				storageTiming.DoneAckRelease += time.Since(started).Microseconds()
				f := byTaskID[r.TaskID]
				if _, live := permits[permitKey(r.TaskID, r.ChunkIndex)]; !live && f != nil {
					f.NeedsRecovery = true
				}
				break
			}
		case <-ctx.Done():
			if err := persist(p, files, global, o.StateRoot, secret); err != nil {
				return nil, err
			}
			return nil, ctx.Err()
		case h := <-heartbeats:
			if control != nil && verifyControlHeartbeat(runtime, h, time.Now().UTC()) != nil {
				continue
			}
			if runtime.ValidateHeartbeat(h, time.Now().UTC()) == nil && ((p.Version == SecureVersion && acceptSignedHeartbeat(h, o.HeartbeatTTL, heartbeatSeen, time.Now().UTC())) || (p.Version == Version && acceptHeartbeat(h, o.HeartbeatKeys, o.RequireAuthenticatedHeartbeats, o.HeartbeatTTL, heartbeatSeen, time.Now().UTC()))) {
				if !registerBatchHeartbeat(global, h, time.Now().UTC(), control != nil) {
					if !incompatibleSeen[h.AgentID] {
						incompatibleSeen[h.AgentID] = true
						if e := recorder.Emit(transfermetrics.Event{Type: "agent_control_incompatible", SessionID: p.BatchID, AgentID: h.AgentID, Reason: "task_dedup_done_unsupported"}); e != nil {
							return nil, e
						}
					}
				}
				if o.QoS.AdaptiveNetwork {
					stats := global.Agents[h.AgentID]
					capacity := min(stats.Capacity, global.Config.MaxInFlightPerAgent)
					if capacity <= 0 {
						capacity = global.Config.MaxInFlightPerAgent
					}
					if e := ctl.UpdateAgent(qos.AgentConfig{ID: h.AgentID, Capacity: capacity, Authenticated: true, Eligible: stats.Registered && !stats.Revoked && !stats.Quarantined && compatibleEvidenceMode(stats.Capabilities, p.Security != nil && p.Security.RequireProvenanceV2), LastSeen: h.Timestamp, HeartbeatTTL: o.HeartbeatTTL}, time.Now().UTC()); e != nil {
						return nil, e
					}
				}
				started := time.Now()
				if e := persistSecurity(p, global, o.StateRoot, secret); e != nil {
					return nil, e
				}
				storageTiming.HeartbeatCheckpoint += time.Since(started).Microseconds()
			}
		case r := <-results:
			f := bySession[r.SessionID]
			if !resultIdentity(f, r) || runtime.ValidateResult(r, f.Manifest, time.Now().UTC()) != nil {
				continue
			}
			if control != nil && p.Version == Version && verifyControlResult(runtime, r, time.Now().UTC()) != nil {
				continue
			}
			if !ownedResult(f, r) {
				continue
			}
			ch := f.State.Chunks[r.ChunkIndex]
			if ch == nil {
				continue
			}
			previous := ch.State
			attempt := ch.Attempt
			applyErr := f.State.ApplyVerifiedResult(r, f.Manifest, secret, time.Now().UTC())
			syncNetwork(global, files, f.State)
			verifiedTransition := applyErr == nil && previous == scheduler.StateInProgress && attempt == r.Attempt && ch.State == scheduler.StateCompleted && ch.ReceiptVerified
			verifiedPayload := int64(0)
			operationMS := int64(0)
			operationalFailure := qos.FailureKind("")
			if verifiedTransition {
				verifiedPayload = f.Manifest.Chunks[r.ChunkIndex].Size
			}
			if active, ok := permits[permitKey(f.Entry.TaskID, r.ChunkIndex)]; ok {
				operationMS = time.Since(active.Started).Milliseconds()
			}
			if previous == scheduler.StateInProgress && attempt == r.Attempt && ch.State != scheduler.StateInProgress {
				storageFailure := r.ReceiverReason == string(protocol.RejectWriteFailed) || (r.Receipt != nil && r.Receipt.Reason == string(protocol.RejectWriteFailed))
				resultAuthenticated := p.Version == SecureVersion || (control != nil && p.Version == Version)
				failure := networkFailureKind(r, applyErr, resultAuthenticated)
				operationalFailure = failure
				if o.QoS.AdaptiveNetwork {
					hbAt, capacityAuthenticated := acceptedCapacityHeartbeat(r.AgentID, p.Version == SecureVersion, control != nil, o.RequireAuthenticatedHeartbeats, o.HeartbeatKeys, heartbeatSeen)
					stats := global.Agents[r.AgentID]
					capacity := min(stats.Capacity, global.Config.MaxInFlightPerAgent)
					if capacity <= 0 {
						capacity = global.Config.MaxInFlightPerAgent
					}
					if e := ctl.UpdateAgent(qos.AgentConfig{ID: r.AgentID, Capacity: capacity, Authenticated: capacityAuthenticated, Eligible: stats.Registered && !stats.Revoked && !stats.Quarantined && compatibleEvidenceMode(stats.Capabilities, p.Security != nil && p.Security.RequireProvenanceV2), LastSeen: hbAt, HeartbeatTTL: o.HeartbeatTTL}, time.Now().UTC()); e != nil {
						return nil, e
					}
				}
				release(f, r.ChunkIndex, ch.State != scheduler.StateCompleted, !storageFailure && (ch.State == scheduler.StateCompleted || r.Status == protocol.ResultFailed), failure)
			}
			reason := "receiver_receipt_verified"
			if applyErr != nil {
				reason = applyErr.Error()
			}
			verdict, receiptReason := resultReceiptVerdict(r, applyErr, verifiedTransition)
			eventStarted := time.Now()
			if err := recorder.Emit(transfermetrics.Event{Type: "batch_result", SessionID: f.Manifest.SessionID, FileID: f.Manifest.FileID, ChunkIndex: r.ChunkIndex, Attempt: r.Attempt, AgentID: r.AgentID, Status: string(ch.State), Reason: reason, Bytes: verifiedPayload, DurationMS: operationMS, Metrics: map[string]any{"task_id": f.Entry.TaskID, "verified_transition": verifiedTransition, "verified_representation_bytes": verifiedPayload, "measured_operation_duration_ms": operationMS, "duplicate_result": errors.Is(applyErr, scheduler.ErrDuplicateResult), "representation_kind": f.Manifest.StorageProfile, "raw_result_status": observedResultStatus(r.Status), "raw_result_reason": observedReasonCode(r.Reason), "raw_result_trust": "coordinator_observed", "receipt_verification_verdict": verdict, "receipt_reason_code": receiptReason, "result_authenticated": p.Version == SecureVersion || (control != nil && p.Version == Version), "result_provenance": f.State.LastResultProvenance, "operational_failure_kind": string(operationalFailure)}}); err != nil {
				return nil, err
			}
			storageTiming.AuditEvent += time.Since(eventStarted).Microseconds()
			checkpointStarted := time.Now()
			if err := persistChanged(p, files, global, o.StateRoot, secret, f); err != nil {
				return nil, err
			}
			storageTiming.ResultCheckpoint += time.Since(checkpointStarted).Microseconds()
		case <-ticker.C:
		}
	}
}

func buildCompletion(ctx context.Context, o RunOptions, p *Plan, files []*fileRun, secret []byte, recorder *transfermetrics.Recorder) (*CompletionReceipt, error) {
	receipt := &CompletionReceipt{Version: Version, BatchID: p.BatchID, PlanDigest: p.Digest(), CreatedAt: time.Now().UTC()}
	for _, f := range files {
		status, err := fetchStatus(ctx, o.Client, o.ReceiverURL, f.Entry)
		if err != nil {
			return nil, err
		}
		reused, err := verifyFreshStatus(p, f.Entry, status, secret)
		if err != nil {
			return nil, err
		}
		if err := ValidateFileStatusWithReuse(status.SessionStatus, f.Manifest, secret, true, reused); err != nil {
			return nil, err
		}
		if !status.FinalFileVerified || status.Lifecycle != "completed" || status.ActualFinalFileHash != f.Entry.FinalHash {
			return nil, fmt.Errorf("partial batch: %s has not verified and committed; use run --resume", f.Entry.RelativePath)
		}
		receiverID := "local-receiver"
		if p.Security != nil {
			receiverID = p.Security.ReceiverID
		}
		if err := VerifyFileVerification(p, f.Entry, status.SessionStatus, status.Verification, receiverID, status.challenge, secret, time.Now().UTC()); err != nil {
			return nil, err
		}
		receipt.Files = append(receipt.Files, CompletedFile{Entry: f.Entry, Committed: true, ReceiverStatus: status.SessionStatus, Verification: status.Verification})
	}
	if p.Version == SecureVersion {
		var err error
		receipt.Version = SecureVersion
		attestationStarted := time.Now()
		if recorder != nil {
			if err := emitReceiverConfirmation(recorder, p.BatchID, nil, "batch_attestation", "started", time.Time{}); err != nil {
				return nil, err
			}
		}
		receipt.ReceiverAttestation, err = FetchAttestation(ctx, o.Client, o.ReceiverURL, p, secret, o.Security)
		if err == nil {
			for i, f := range receipt.Files {
				att := receipt.ReceiverAttestation.Files[i]
				if att.Entry != f.Entry || !att.Committed || att.Disposition != f.Verification.Disposition || !sameAuthenticatedStatus(att.ReceiverStatus, f.ReceiverStatus) {
					err = errors.New("Receiver attestation differs from verified completion")
					break
				}
			}
		}
		if recorder != nil {
			outcome := "unconfirmed"
			if err == nil {
				outcome = "verified"
			}
			if observationErr := emitReceiverConfirmation(recorder, p.BatchID, nil, "batch_attestation", outcome, attestationStarted); observationErr != nil {
				return nil, observationErr
			}
		}
		if err != nil {
			return nil, err
		}
	}
	receipt.CreatedAt = time.Now().UTC()
	receipt.MAC = receiptMAC(receipt, secret)
	return receipt, nil
}

func persist(p *Plan, files []*fileRun, global *scheduler.State, root string, key []byte) error {
	return persistChanged(p, files, global, root, key, nil)
}
func persistSecurity(p *Plan, global *scheduler.State, root string, key []byte) error {
	return scheduler.SaveCheckpointWithMetadata(filepath.Join(root, "security.checkpoint.json"), "batch-"+p.BatchID, p.BatchID, global, scheduler.CheckpointMetadata{ManifestDigest: p.Digest(), Lifecycle: "active", ExpiresAt: p.ExpiresAt, AuthKey: key})
}
func sameAuthenticatedStatus(a, b receiver.SessionStatus) bool {
	x, _ := json.Marshal(a.AuthFields())
	y, _ := json.Marshal(b.AuthFields())
	return string(x) == string(y) && a.Signature == b.Signature
}
func persistChanged(p *Plan, files []*fileRun, global *scheduler.State, root string, key []byte, changed *fileRun) error {
	meta := scheduler.CheckpointMetadata{ManifestDigest: p.Digest(), Lifecycle: "active", ExpiresAt: p.ExpiresAt, AuthKey: key}
	if err := scheduler.SaveCheckpointWithMetadata(filepath.Join(root, "security.checkpoint.json"), "batch-"+p.BatchID, p.BatchID, global, meta); err != nil {
		return err
	}
	progress := Progress{Version: p.Version, BatchID: p.BatchID, PlanDigest: p.Digest(), UpdatedAt: time.Now().UTC()}
	for _, f := range files {
		meta.ManifestDigest = f.Entry.ManifestDigest
		meta.ExpiresAt = f.Expiry
		meta.Lifecycle = "active"
		if f.State.FinalFileVerified {
			meta.Lifecycle = "completed"
		}
		path, err := SafeJoin(root, "files/"+f.Entry.TaskID+"/coordinator.checkpoint.json")
		if err != nil {
			return err
		}
		if changed == nil || changed == f {
			if err := scheduler.SaveCheckpointWithMetadata(path, f.Manifest.FileID, f.Manifest.SessionID, f.State, meta); err != nil {
				return err
			}
		}
		done, rejected, failed := f.State.Counts()
		progress.Files = append(progress.Files, FileProgress{TaskID: f.Entry.TaskID, RelativePath: f.Entry.RelativePath, Completed: done, Rejected: rejected, Failed: failed, Total: f.Manifest.TotalChunks, FinalVerified: f.State.FinalFileVerified})
	}
	progress.MAC = progressMAC(&progress, key)
	return persistProgress(root, progress, key)
}

// Progress contains only derived counters, not admission or attempt identity.
// Preserve its last change time when those counters are unchanged; publication
// still commits both authoritative checkpoints before returning.
func persistProgress(root string, progress Progress, key []byte) error {
	path := filepath.Join(root, "progress.json")
	var previous Progress
	if err := readJSON(path, &previous); err == nil &&
		previous.Version == progress.Version && previous.BatchID == progress.BatchID && previous.PlanDigest == progress.PlanDigest &&
		validMAC(previous.MAC, progressMAC(&previous, key)) && len(previous.Files) == len(progress.Files) {
		unchanged := true
		for i := range progress.Files {
			if previous.Files[i] != progress.Files[i] {
				unchanged = false
				break
			}
		}
		if unchanged {
			return nil
		}
	}
	return storageutil.WriteJSON(path, ".progress-", progress)
}
func syncNetwork(global *scheduler.State, files []*fileRun, updated *scheduler.State) {
	global.NetworkFailures = updated.NetworkFailures
	global.SharedNetworkDegraded = updated.SharedNetworkDegraded
	global.NetworkFailureRate = updated.NetworkFailureRate
	for _, f := range files {
		f.State.NetworkFailures = global.NetworkFailures
		f.State.SharedNetworkDegraded = global.SharedNetworkDegraded
		f.State.NetworkFailureRate = global.NetworkFailureRate
	}
}
func permitKey(taskID string, index int) string { return fmt.Sprintf("%s:%d", taskID, index) }
func validEndpoint(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("sender/receiver must be an http(s) base URL without credentials, query or fragment")
	}
	return nil
}
func makeTask(f *fileRun, index, attempt int, agent, senderURL, receiverURL string, key []byte) protocol.ChunkTask {
	m := f.Manifest
	task := protocol.ChunkTask{TraceID: fmt.Sprintf("%s-%d-%d", m.SessionID, index, attempt), FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ManifestDigest: f.Entry.ManifestDigest, Attempt: attempt, SenderURL: strings.TrimRight(senderURL, "/") + "/files/" + f.Entry.TaskID, ReceiverURL: strings.TrimRight(receiverURL, "/") + "/files/" + f.Entry.TaskID, AgentHint: agent, Chunk: m.Chunks[index], AvoidAgents: f.State.AvoidAgents(index)}
	task.AssignmentSignature = transfercrypto.SignAssignment(key, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: index, Attempt: attempt, AssignedAgent: agent})
	return task
}

type freshStatus struct {
	IncrementalStatus
	challenge string
}

func fetchStatus(ctx context.Context, client *http.Client, base string, e Entry) (freshStatus, error) {
	var status freshStatus
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return status, err
	}
	status.challenge = hex.EncodeToString(nonce[:])
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(base, "/")+"/files/"+e.TaskID+"/status?session_id="+url.QueryEscape(e.SessionID)+"&"+VerificationNonceQuery+"="+status.challenge, nil)
	if err != nil {
		return status, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return status, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return status, fmt.Errorf("status HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&status)
	return status, err
}

// reconcileFileState authenticates the Receiver snapshot before recovering any
// local state. Attempt numbers and global Agent evidence survive recovery.
func reconcileFileState(s *scheduler.State, m *manifest.Manifest, status receiver.SessionStatus, key []byte, budget int, now time.Time, reuse ...bool) error {
	reused := len(reuse) > 0 && reuse[0]
	if err := ValidateFileStatusWithReuse(status, m, key, false, reused); err != nil {
		return err
	}
	if len(s.Chunks) != m.TotalChunks {
		return errors.New("checkpoint chunk set does not match manifest")
	}
	for i := 0; i < m.TotalChunks; i++ {
		if s.Chunks[i] == nil || s.Chunks[i].Index != i {
			return errors.New("checkpoint chunk indices do not match manifest")
		}
	}
	// Validate the retry counter before clearing stale completion provenance.
	if budget > 0 {
		if err := s.GrantResumeAttempts(budget); err != nil {
			return err
		}
	}
	indices := append([]int(nil), VerifiedForRecovery(status)...)
	seen := map[int]bool{}
	for _, i := range indices {
		seen[i] = true
	}
	for _, i := range status.VerifiedChunks {
		if !seen[i] {
			indices = append(indices, i)
			seen[i] = true
		}
	}
	if err := s.ReconcileReceiverSnapshot(indices, now); err != nil {
		return err
	}
	for i, ch := range s.Chunks {
		ch.ExpectedSize = m.Chunks[i].Size
	}
	s.FinalFileVerified = status.FinalFileVerified
	return nil
}

func validateStatus(s receiver.SessionStatus, m *manifest.Manifest, key []byte) error {
	if s.Version < 2 || s.SessionID != m.SessionID || s.ManifestDigest != manifest.IdentityDigest(m) || s.TotalChunks != m.TotalChunks || s.ExpectedFinalFileHash != m.FinalFileHash || !transfercrypto.VerifyStatusSignature(key, s.AuthFields(), s.Signature) {
		return errors.New("receiver status authentication or manifest binding failed")
	}
	if s.ExpiresAt.IsZero() || time.Now().After(s.ExpiresAt) || s.Lifecycle == "expired" {
		return errors.New("receiver resume state expired")
	}
	switch s.Lifecycle {
	case "created", "active", "recovering", "completed":
	default:
		return errors.New("unsupported receiver lifecycle")
	}
	seen := map[int]bool{}
	for _, i := range s.VerifiedChunks {
		if i < 0 || i >= m.TotalChunks || seen[i] {
			return errors.New("invalid receiver verified-chunk bitmap")
		}
		seen[i] = true
	}
	if len(seen) != s.CompletedChunks {
		return errors.New("receiver completed count differs from verified bitmap")
	}
	if s.FinalFileVerified && (s.CompletedChunks != m.TotalChunks || s.ActualFinalFileHash != m.FinalFileHash || s.Lifecycle != "completed") {
		return errors.New("invalid receiver completion attestation")
	}
	return nil
}
func progressMAC(p *Progress, key []byte) string {
	copy := *p
	copy.MAC = ""
	return objectMAC("secure-transfer-batch-progress-v1", copy, key)
}
func receiptMAC(r *CompletionReceipt, key []byte) string {
	copy := *r
	copy.MAC = ""
	return objectMAC("secure-transfer-batch-receipt-v1", copy, key)
}

func Status(root string, key []byte, security ...SecurityOptions) (*Progress, error) {
	p, err := Load(root, key, security...)
	if err != nil {
		return nil, err
	}
	var progress Progress
	if err := readJSON(filepath.Join(root, "progress.json"), &progress); err != nil {
		return nil, err
	}
	if progress.Version != p.Version || progress.BatchID != p.BatchID || progress.PlanDigest != p.Digest() || !validMAC(progress.MAC, progressMAC(&progress, key)) {
		return nil, errors.New("batch progress authentication failed")
	}
	return &progress, nil
}
func Verify(root, dest string, key []byte, security ...SecurityOptions) (*CompletionReceipt, error) {
	p, err := Load(root, key, security...)
	if err != nil {
		return nil, err
	}
	var r CompletionReceipt
	if err := readJSON(filepath.Join(root, "receipt.json"), &r); err != nil {
		return nil, err
	}
	if r.Version != p.Version || r.BatchID != p.BatchID || r.PlanDigest != p.Digest() || len(r.Files) != len(p.Entries) || !validMAC(r.MAC, receiptMAC(&r, key)) {
		return nil, errors.New("batch completion receipt authentication failed")
	}
	if p.Version == SecureVersion {
		if r.ReceiverAttestation == nil {
			return nil, errors.New("Receiver attestation missing")
		}
		if err := VerifyBatchAttestation(p, r.ReceiverAttestation, key, firstSecurity(security), "", r.CreatedAt); err != nil {
			return nil, err
		}
	}
	for i, f := range r.Files {
		e := p.Entries[i]
		if f.Entry != e || !f.Committed || !f.ReceiverStatus.FinalFileVerified {
			return nil, errors.New("batch receipt has missing or uncommitted files")
		}
		m, err := LoadFile(root, e, key)
		if err != nil {
			return nil, err
		}
		reused := false
		if f.Verification != nil {
			receiverID := "local-receiver"
			if p.Security != nil {
				receiverID = p.Security.ReceiverID
			}
			if err := VerifyFileVerification(p, e, f.ReceiverStatus, f.Verification, receiverID, f.Verification.Challenge, key, r.CreatedAt); err != nil {
				return nil, err
			}
			reused = f.Verification.Disposition == VerificationExistingReuse
		} else if p.Version == SecureVersion {
			return nil, errors.New("completion proof missing")
		}
		if err := ValidateFileStatusWithReuse(f.ReceiverStatus, m, key, true, reused); err != nil {
			return nil, err
		}
		if p.Version == SecureVersion && (r.ReceiverAttestation.Files[i].Disposition != f.Verification.Disposition || !sameAuthenticatedStatus(r.ReceiverAttestation.Files[i].ReceiverStatus, f.ReceiverStatus)) {
			return nil, errors.New("completion disposition differs from Receiver attestation")
		}
		path, err := SafeJoin(dest, e.RelativePath)
		if err != nil {
			return nil, err
		}
		_ = path
		h, n, err := HashStableFile(dest, e.RelativePath)
		if err != nil {
			return nil, err
		}
		if h != e.FinalHash || n != e.Size {
			return nil, fmt.Errorf("committed output changed: %s", e.RelativePath)
		}
	}
	return &r, nil
}
func validateCompletedStatus(s receiver.SessionStatus, m *manifest.Manifest, key []byte) error {
	if s.Version < 2 || s.SessionID != m.SessionID || s.ManifestDigest != manifest.IdentityDigest(m) || s.TotalChunks != m.TotalChunks || s.CompletedChunks != m.TotalChunks || s.ExpectedFinalFileHash != m.FinalFileHash || s.ActualFinalFileHash != m.FinalFileHash || !s.FinalFileVerified || s.Lifecycle != "completed" || !transfercrypto.VerifyStatusSignature(key, s.AuthFields(), s.Signature) {
		return errors.New("invalid completed receiver status")
	}
	seen := map[int]bool{}
	for _, i := range s.VerifiedChunks {
		if i < 0 || i >= m.TotalChunks || seen[i] {
			return errors.New("invalid completed receiver bitmap")
		}
		seen[i] = true
	}
	if len(seen) != m.TotalChunks {
		return errors.New("incomplete completed receiver bitmap")
	}
	return nil
}

func ownedResult(f *fileRun, r protocol.ChunkResult) bool {
	if !resultIdentity(f, r) {
		return false
	}
	ch := f.State.Chunks[r.ChunkIndex]
	return ch != nil && ch.State == scheduler.StateInProgress && ch.Attempt == r.Attempt && ch.AssignedAgent == r.AgentID
}

func resultIdentity(f *fileRun, r protocol.ChunkResult) bool {
	return f != nil && r.SessionID == f.Manifest.SessionID && r.FileID == f.Manifest.FileID && r.ManifestDigest == f.Entry.ManifestDigest && r.ManifestID == f.Manifest.ManifestID && r.ChunkIndex >= 0 && r.ChunkIndex < f.Manifest.TotalChunks
}

func verifyFreshStatus(p *Plan, e Entry, s freshStatus, key []byte) (bool, error) {
	if !s.FinalFileVerified {
		return false, nil
	}
	id := "local-receiver"
	if p.Security != nil {
		id = p.Security.ReceiverID
	}
	if err := VerifyFileVerification(p, e, s.SessionStatus, s.Verification, id, s.challenge, key, time.Now().UTC()); err != nil {
		return false, err
	}
	reused := s.Verification.Disposition == VerificationExistingReuse
	if reused && p.Version == SecureVersion && !p.Security.AllowIncrementalReuse {
		return false, errors.New("Receiver reuse contradicts signed batch policy")
	}
	return reused, nil
}

// FetchVerifiedFileStatus shares the batch status/proof authentication path with
// the existing transferctl Monitor; it never returns unvalidated browser data.
func FetchVerifiedFileStatus(ctx context.Context, client *http.Client, base string, p *Plan, e Entry, m *manifest.Manifest, key []byte) (receiver.SessionStatus, error) {
	s, err := fetchStatus(ctx, client, base, e)
	if err != nil {
		return s.SessionStatus, err
	}
	reuse, err := verifyFreshStatus(p, e, s, key)
	if err != nil {
		return s.SessionStatus, err
	}
	err = ValidateFileStatusWithReuse(s.SessionStatus, m, key, false, reuse)
	return s.SessionStatus, err
}
func authenticatedDrainResult(runtime *SecurityRuntime, f *fileRun, r protocol.ChunkResult, key []byte, now time.Time) bool {
	if runtime.Plan.Version == SecureVersion {
		return true
	} // ValidateResult already verified the independent Agent signature.
	if runtime.Options.AgentKeys != nil {
		pub, err := runtime.Options.AgentKeys.PublicKey(r.AgentID, r.AgentKeyID, now)
		if err == nil && transfercrypto.VerifyAgentResultSignature(pub, r) {
			return true
		}
	}
	return r.Receipt != nil && scheduler.VerifyReceiptForResult(r, f.Manifest, key) == nil
}
func verifyControlHeartbeat(runtime *SecurityRuntime, h protocol.AgentHeartbeat, now time.Time) error {
	if runtime.Plan.Version == SecureVersion {
		return nil
	}
	pub, err := runtime.Options.AgentKeys.PublicKey(h.AgentID, h.AgentKeyID, now)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentHeartbeatSignature(pub, h) {
		return errors.New("console requires a signed Agent heartbeat")
	}
	return nil
}
func verifyControlResult(runtime *SecurityRuntime, r protocol.ChunkResult, now time.Time) error {
	pub, err := runtime.Options.AgentKeys.PublicKey(r.AgentID, r.AgentKeyID, now)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentResultSignature(pub, r) {
		return errors.New("console requires a signed Agent result")
	}
	return runtime.Replay.ValidateTimestampAndNonce(r.AgentID, r.AgentKeyID, r.RequestID, r.SessionID, r.CompletedAt, now)
}

// Admit only the number of shards still needed for reconstruction. Untouched
// data shards precede parity; retries follow untouched alternatives.
func selectErasureDueTasks(m *manifest.Manifest, s *scheduler.State, due []int) []int {
	set := map[int]bool{}
	for _, i := range due {
		set[i] = true
	}
	selected := make([]int, 0, len(due))
	width := m.ErasureCoding.DataShards + m.ErasureCoding.ParityShards
	if width <= 0 {
		return nil
	}
	for start := 0; start < len(m.Chunks); start += width {
		done, active := 0, 0
		end := min(start+width, len(m.Chunks))
		for i := start; i < end; i++ {
			r := s.Chunks[i]
			if r.State == scheduler.StateCompleted {
				done++
			} else if r.State == scheduler.StateInProgress {
				active++
			}
		}
		need := m.ErasureCoding.DataShards - done - active
		for _, phase := range []int{0, 1, 2} {
			for i := start; i < end && need > 0; i++ {
				if !set[i] {
					continue
				}
				r := s.Chunks[i]
				data := i-start < m.ErasureCoding.DataShards
				if phase == 0 && data && r.Attempt == 0 || phase == 1 && !data && r.Attempt == 0 || phase == 2 && r.Attempt > 0 {
					selected = append(selected, i)
					delete(set, i)
					need--
				}
			}
		}
	}
	return selected
}

func acceptHeartbeat(h protocol.AgentHeartbeat, keys map[string][]byte, required bool, ttl time.Duration, seen map[string]time.Time, now time.Time) bool {
	if h.AgentID == "" || h.Timestamp.IsZero() || h.Timestamp.Before(now.Add(-2*ttl)) || h.Timestamp.After(now.Add(ttl)) {
		return false
	}
	key, known := keys[h.AgentID]
	if (known && !transfercrypto.VerifyHeartbeat(key, h)) || (required && !known) || (!known && h.Signature != "") {
		return false
	}
	if previous, ok := seen[h.AgentID]; ok && !h.Timestamp.After(previous) {
		return false
	}
	// Bound replay cache cardinality even when running the optional legacy mode.
	if _, ok := seen[h.AgentID]; !ok && len(seen) >= 10000 {
		return false
	}
	seen[h.AgentID] = h.Timestamp
	return true
}

func acceptSignedHeartbeat(h protocol.AgentHeartbeat, ttl time.Duration, seen map[string]time.Time, now time.Time) bool {
	if h.AgentID == "" || h.Timestamp.IsZero() || h.Timestamp.Before(now.Add(-2*ttl)) || h.Timestamp.After(now.Add(ttl)) {
		return false
	}
	if old, ok := seen[h.AgentID]; ok && !h.Timestamp.After(old) {
		return false
	}
	if _, ok := seen[h.AgentID]; !ok && len(seen) >= 10000 {
		return false
	}
	seen[h.AgentID] = h.Timestamp
	return true
}

func supportsTaskDone(capabilities []string) bool {
	for _, c := range capabilities {
		if c == "task-dedup-done-v1" {
			return true
		}
	}
	return false
}
func fileHasPermits(permits map[string]activePermit, task string) bool {
	for _, p := range permits {
		if p.Permit.TaskID == task {
			return true
		}
	}
	return false
}

func registerBatchHeartbeat(s *scheduler.State, h protocol.AgentHeartbeat, now time.Time, controlEnabled bool) bool {
	s.RegisterHeartbeat(h, now)
	compatible := !controlEnabled || supportsTaskDone(h.Capabilities)
	if !compatible {
		stats := s.Agents[h.AgentID]
		stats.Registered = false
		stats.LastTransitionReason = "task_dedup_done_unsupported"
	} else if stats := s.Agents[h.AgentID]; stats.LastTransitionReason == "task_dedup_done_unsupported" {
		stats.LastTransitionReason = ""
	}
	return compatible
}
