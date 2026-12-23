package batch

// Control state is separate from transfer credentials. Its MAC binds a local
// console credential to one signed plan; the runner remains the sole scheduler
// owner. A reservation is the admission linearization point: a command accepted
// afterwards drains that reservation, but cannot admit a new chunk.
import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

var ErrControlConflict = errors.New("control generation changed")
var ErrControlOffline = errors.New("batch runner is not connected")
var ErrControlTerminal = errors.New("completed transfer cannot be controlled")

const ControlFreshness = 5 * time.Second

// Idle pulses retain the same freshness bound while avoiding a durable rewrite
// for every scheduler event. Admissions and releases still refresh immediately.
const controlPulseInterval = time.Second
const maxControlGeneration = uint64(9007199254740991)

type TaskControl struct {
	Desired string `json:"desired"`
	Phase   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
}
type ControlReservation struct {
	TaskID      string              `json:"task_id"`
	Owner       string              `json:"owner"`
	AgentID     string              `json:"agent_id,omitempty"`
	ChunkIndex  int                 `json:"chunk_index"`
	Attempt     int                 `json:"attempt"`
	PublishedAt time.Time           `json:"published_at"`
	Task        *protocol.ChunkTask `json:"task,omitempty"`
}
type ControlState struct {
	Version      int                           `json:"version"`
	BatchID      string                        `json:"batch_id"`
	PlanDigest   string                        `json:"plan_digest"`
	Generation   uint64                        `json:"generation"`
	Batch        TaskControl                   `json:"batch"`
	Tasks        map[string]TaskControl        `json:"tasks"`
	Reservations map[string]ControlReservation `json:"reservations"`
	Owner        string                        `json:"owner,omitempty"`
	Heartbeat    time.Time                     `json:"heartbeat"`
	MAC          string                        `json:"mac"`
	Events       []ControlEvent                `json:"events,omitempty"`
}
type ControlEvent struct {
	Timestamp    time.Time `json:"timestamp"`
	Type         string    `json:"type"`
	TaskID       string    `json:"task_id,omitempty"`
	State        string    `json:"state"`
	Generation   uint64    `json:"generation"`
	PreviousHash string    `json:"previous_hash,omitempty"`
	Hash         string    `json:"hash"`
	MAC          string    `json:"mac"`
}
type ControlStore struct {
	root        string
	key         []byte
	plan        *Plan
	maxInFlight int
	clock       func() time.Time
}

func (s *ControlStore) sampleClock() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// Advance the caller's timestamp by the actual lock/read wait. time.Time's
// monotonic component protects production waits while preserving supplied
// timestamps for deterministic callers.
func (s *ControlStore) waitedNow(now, started time.Time) time.Time {
	elapsed := s.sampleClock().Sub(started)
	if elapsed < 0 {
		elapsed = 0
	}
	return now.Add(elapsed)
}

func updateControlHeartbeat(v *ControlState, now time.Time) {
	if now.After(v.Heartbeat) {
		v.Heartbeat = now
	}
}

// LoadControlToken never falls back to the transfer secret and never prints the
// token. Creation is exclusive; an existing credential is retained on restart.
func LoadControlToken(path string, create bool) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("control token file is required")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && create {
		var raw [32]byte
		if _, err = rand.Read(raw[:]); err != nil {
			return nil, err
		}
		data = []byte(base64.RawURLEncoding.EncodeToString(raw[:]) + "\n")
		f, e := createControlFile(path)
		if errors.Is(e, os.ErrExist) {
			return LoadControlToken(path, false)
		}
		if e != nil {
			return nil, e
		}
		_, e = f.Write(data)
		if e == nil {
			e = f.Sync()
		}
		closeErr := f.Close()
		if e == nil {
			e = closeErr
		}
		if e != nil {
			return nil, e
		}
		err = nil
	}
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("control token must be a regular private file")
	}
	if err := validateControlFile(path, info); err != nil {
		return nil, err
	}
	value := strings.TrimSpace(string(data))
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("control token must encode 32 random bytes")
	}
	return []byte(value), nil
}
func OpenControl(root string, p *Plan, token []byte) (*ControlStore, error) {
	if p == nil || len(token) < 32 {
		return nil, errors.New("plan and independent control credential required")
	}
	sum := sha256.Sum256(append([]byte("batch-console-control-v1\x00"), token...))
	return &ControlStore{root: root, plan: p, key: sum[:]}, nil
}
func (s *ControlStore) initial() ControlState {
	v := ControlState{Version: 1, BatchID: s.plan.BatchID, PlanDigest: s.plan.Digest(), Generation: 1, Batch: TaskControl{Desired: "running", Phase: "running"}, Tasks: map[string]TaskControl{}, Reservations: map[string]ControlReservation{}}
	for _, e := range s.plan.Entries {
		v.Tasks[e.TaskID] = TaskControl{Desired: "running", Phase: "running"}
	}
	return v
}
func controlMAC(v ControlState, key []byte) string {
	v.MAC = ""
	data, _ := json.Marshal(v)
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}
func (s *ControlStore) read() (ControlState, error) {
	data, err := storageutil.ReadFile(filepath.Join(s.root, "control.json"))
	if errors.Is(err, os.ErrNotExist) {
		return s.initial(), nil
	}
	if err != nil {
		return ControlState{}, err
	}
	var v ControlState
	if err = json.Unmarshal(data, &v); err != nil {
		return v, errors.New("invalid control state")
	}
	got, e := hex.DecodeString(v.MAC)
	want, _ := hex.DecodeString(controlMAC(v, s.key))
	if e != nil || !hmac.Equal(got, want) || v.Version != 1 || v.BatchID != s.plan.BatchID || v.PlanDigest != s.plan.Digest() {
		return v, errors.New("control state authentication failed")
	}
	if v.Generation == 0 || v.Generation > maxControlGeneration || len(v.Tasks) != len(s.plan.Entries) || v.Reservations == nil {
		return v, errors.New("invalid control state structure")
	}
	for _, e := range s.plan.Entries {
		t, ok := v.Tasks[e.TaskID]
		if !ok || !validControl(t) {
			return v, errors.New("invalid task control state")
		}
	}
	if !validControl(v.Batch) {
		return v, errors.New("invalid batch control state")
	}
	for _, r := range v.Reservations {
		if _, ok := v.Tasks[r.TaskID]; !ok || r.Owner != v.Owner || r.Owner == "" {
			return v, errors.New("invalid control reservation")
		}
	}
	for i, e := range v.Events {
		if i > 0 && e.PreviousHash != v.Events[i-1].Hash {
			return v, errors.New("control event chain invalid")
		}
		if controlEventHash(e) != e.Hash || !validMAC(e.MAC, controlEventMAC(e, s.key)) {
			return v, errors.New("control event authentication failed")
		}
	}
	return v, nil
}
func controlEventHash(e ControlEvent) string {
	e.Hash = ""
	e.MAC = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func controlEventMAC(e ControlEvent, key []byte) string {
	e.MAC = ""
	b, _ := json.Marshal(e)
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *ControlStore) event(v *ControlState, task, typ, phase string, now time.Time) {
	e := ControlEvent{Timestamp: now, Type: typ, TaskID: task, State: phase, Generation: v.Generation}
	if n := len(v.Events); n > 0 {
		e.PreviousHash = v.Events[n-1].Hash
	}
	e.Hash = controlEventHash(e)
	e.MAC = controlEventMAC(e, s.key)
	v.Events = append(v.Events, e)
	if len(v.Events) > 200 {
		v.Events = v.Events[len(v.Events)-200:]
	}
}
func validControl(t TaskControl) bool {
	if t.Desired != "running" && t.Desired != "paused" && t.Desired != "cancelled" {
		return false
	}
	switch t.Phase {
	case "running", "draining", "paused", "cancelling", "cancelled", "completed", "failed":
		return true
	}
	return false
}
func (s *ControlStore) transaction(fn func(*ControlState) error) (ControlState, error) {
	var unlock func()
	var err error
	for i := 0; i < 100; i++ {
		unlock, err = lockRole(s.root, "control")
		if err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil {
		return ControlState{}, errors.New("control state is busy")
	}
	defer unlock()
	v, err := s.read()
	if err != nil {
		return v, err
	}
	if fn == nil {
		return v, nil
	}
	previousMAC := v.MAC
	oldBatch := v.Batch.Phase
	oldTasks := map[string]string{}
	for id, t := range v.Tasks {
		oldTasks[id] = t.Phase
	}
	if err = fn(&v); err != nil {
		return v, err
	}
	if oldBatch != v.Batch.Phase {
		s.event(&v, "", "control_phase_changed", v.Batch.Phase, time.Now().UTC())
	}
	for _, e := range s.plan.Entries {
		if oldTasks[e.TaskID] != v.Tasks[e.TaskID].Phase {
			s.event(&v, e.TaskID, "control_phase_changed", v.Tasks[e.TaskID].Phase, time.Now().UTC())
		}
	}
	v.MAC = controlMAC(v, s.key)
	// The authenticated state includes reservations, heartbeats and the event
	// chain. An identical MAC therefore means there is no new state to commit;
	// commands still read and validate the latest generation under the lock.
	if v.MAC == previousMAC {
		return v, nil
	}
	err = storageutil.WriteJSON(filepath.Join(s.root, "control.json"), "control-", v)
	return v, err
}

// Atomic replacement exposes a complete authenticated old or new snapshot.
// Readers need no mutation lock; their generation is checked again by commands.
func (s *ControlStore) Snapshot() (ControlState, error) { return s.read() }
func bumpControl(v *ControlState) error {
	if v.Generation >= maxControlGeneration {
		return errors.New("control generation exhausted")
	}
	v.Generation++
	return nil
}
func (v ControlState) InFlight(task string) int {
	n := 0
	for _, r := range v.Reservations {
		if task == "" || r.TaskID == task {
			n++
		}
	}
	return n
}
func (v ControlState) HasOutstanding(task string, index int) bool {
	for _, r := range v.Reservations {
		if r.TaskID == task && r.ChunkIndex == index {
			return true
		}
	}
	return false
}
func (v ControlState) AgentInFlight(agent string) int {
	n := 0
	for _, r := range v.Reservations {
		if r.AgentID == agent {
			n++
		}
	}
	return n
}
func (v ControlState) Connected(now time.Time) bool {
	return v.Owner != "" && !v.Heartbeat.IsZero() && now.Sub(v.Heartbeat) <= ControlFreshness && now.Sub(v.Heartbeat) >= -time.Second
}
func settleControl(v *ControlState) error {
	changed := false
	for id, t := range v.Tasks {
		old := t.Phase
		if t.Phase != "completed" && t.Phase != "failed" {
			desired := t.Desired
			if v.Batch.Desired != "running" {
				desired = v.Batch.Desired
			}
			switch desired {
			case "paused":
				t.Phase = "paused"
				if v.InFlight(id) > 0 {
					t.Phase = "draining"
				}
			case "cancelled":
				t.Phase = "cancelled"
				if v.InFlight(id) > 0 {
					t.Phase = "cancelling"
				}
			default:
				t.Phase = "running"
			}
		}
		v.Tasks[id] = t
		changed = changed || old != t.Phase
	}
	old := v.Batch.Phase
	if old != "completed" && old != "failed" {
		switch v.Batch.Desired {
		case "paused":
			v.Batch.Phase = "paused"
			if v.InFlight("") > 0 {
				v.Batch.Phase = "draining"
			}
		case "cancelled":
			v.Batch.Phase = "cancelled"
			if v.InFlight("") > 0 {
				v.Batch.Phase = "cancelling"
			}
		default:
			v.Batch.Phase = "running"
		}
	}
	if changed || old != v.Batch.Phase {
		return bumpControl(v)
	}
	return nil
}
func (s *ControlStore) Attach(now time.Time) (string, ControlState, error) {
	started := s.sampleClock()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", ControlState{}, err
	}
	owner := hex.EncodeToString(nonce[:])
	v, err := s.transaction(func(v *ControlState) error {
		v.Owner = owner
		v.Heartbeat = s.waitedNow(now, started)
		for id, r := range v.Reservations {
			r.Owner = owner
			v.Reservations[id] = r
		}
		return settleControl(v)
	})
	return owner, v, err
}
func (s *ControlStore) Command(task, action string, generation uint64, now time.Time) (ControlState, error) {
	started := s.sampleClock()
	return s.transaction(func(v *ControlState) error {
		now = s.waitedNow(now, started)
		if !v.Connected(now) {
			return ErrControlOffline
		}
		t := v.Batch
		if task != "" {
			var ok bool
			t, ok = v.Tasks[task]
			if !ok {
				return errors.New("unknown task")
			}
		}
		desired := ""
		switch action {
		case "pause":
			desired = "paused"
		case "resume":
			desired = "running"
		case "cancel":
			desired = "cancelled"
		default:
			return errors.New("invalid control action")
		}
		if t.Phase == "completed" || v.Batch.Phase == "completed" {
			return ErrControlTerminal
		}
		if t.Desired == desired && t.Phase != "failed" {
			return nil
		}
		if generation != v.Generation {
			return ErrControlConflict
		}
		t.Desired = desired
		t.Reason = ""
		if action == "resume" {
			t.Phase = "running"
		}
		if task == "" {
			v.Batch = t
			if action == "resume" {
				for id, f := range v.Tasks {
					if f.Phase == "failed" {
						f.Phase = "running"
						f.Desired = "running"
						f.Reason = ""
						v.Tasks[id] = f
					}
				}
			}
		} else {
			v.Tasks[task] = t
		}
		if err := bumpControl(v); err != nil {
			return err
		}
		if err := settleControl(v); err != nil {
			return err
		}
		phase := v.Batch.Phase
		if task != "" {
			phase = v.Tasks[task].Phase
		}
		s.event(v, task, "control_"+action, phase, now)
		return nil
	})
}
func (s *ControlStore) Reserve(owner, task string, now time.Time) (string, bool, error) {
	started := s.sampleClock()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", false, err
	}
	id := hex.EncodeToString(nonce[:])
	admitted := false
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		t, ok := v.Tasks[task]
		if !ok {
			return errors.New("unknown task")
		}
		updateControlHeartbeat(v, s.waitedNow(now, started))
		if v.Batch.Desired != "running" || v.Batch.Phase == "failed" || v.Batch.Phase == "completed" || t.Desired != "running" || t.Phase == "failed" || t.Phase == "completed" {
			return nil
		}
		v.Reservations[id] = ControlReservation{TaskID: task, Owner: owner}
		admitted = true
		return nil
	})
	return id, admitted, err
}

// ReserveTask atomically persists the exact authenticated assignment with its
// admission. There is no crash window containing an un-replayable intent.
func (s *ControlStore) ReserveTask(owner, taskID string, task protocol.ChunkTask, now time.Time) (string, bool, error) {
	id, admitted, _, err := s.reserveTask(owner, taskID, task, now)
	return id, admitted, err
}

// The runner can use the already authenticated, committed admission snapshot.
// A command racing after the commit drains this intent; it cannot revoke it.
func (s *ControlStore) reserveTask(owner, taskID string, task protocol.ChunkTask, now time.Time) (string, bool, ControlState, error) {
	started := s.sampleClock()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", false, ControlState{}, err
	}
	id := hex.EncodeToString(nonce[:])
	admitted := false
	v, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		t, ok := v.Tasks[taskID]
		if !ok {
			return errors.New("unknown task")
		}
		if !v.Allows(taskID) {
			return nil
		}
		if v.HasOutstanding(taskID, task.Chunk.Index) || (s.maxInFlight > 0 && v.InFlight("") >= s.maxInFlight) {
			return nil
		}
		_ = t
		valid := false
		for _, e := range s.plan.Entries {
			if e.TaskID == taskID && task.FileID == e.FileID && task.SessionID == e.SessionID && task.ManifestDigest == e.ManifestDigest && task.Chunk.Index >= 0 && task.Attempt > 0 && task.AgentHint != "" {
				if v.InFlight(taskID) >= e.MaxInFlight {
					return nil
				}
				valid = true
				break
			}
		}
		if !valid {
			return errors.New("assignment differs from signed task")
		}
		copy := task
		v.Reservations[id] = ControlReservation{TaskID: taskID, Owner: owner, AgentID: task.AgentHint, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, PublishedAt: now, Task: &copy}
		updateControlHeartbeat(v, s.waitedNow(now, started))
		admitted = true
		return nil
	})
	return id, admitted, v, err
}
func (s *ControlStore) Release(owner, id string, now time.Time) error {
	started := s.sampleClock()
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		delete(v.Reservations, id)
		updateControlHeartbeat(v, s.waitedNow(now, started))
		return settleControl(v)
	})
	return err
}
func (s *ControlStore) Bind(owner, id, agent string, index, attempt int, now time.Time) error {
	_, err := s.transaction(func(v *ControlState) error {
		r, ok := v.Reservations[id]
		if v.Owner != owner || !ok {
			return errors.New("control reservation changed")
		}
		r.AgentID = agent
		r.ChunkIndex = index
		r.Attempt = attempt
		r.PublishedAt = now
		v.Reservations[id] = r
		return nil
	})
	return err
}

// Aggregate ready heartbeats cannot acknowledge an assignment that might still
// be queued in NATS. Only an authenticated matching terminal result drains it.
// ConfirmResult may acknowledge an old attempt without releasing a newer QoS
// permit. Authentication and complete manifest identity checking are caller duties.
func (s *ControlStore) ConfirmResult(owner, task string, r protocol.ChunkResult) error {
	switch r.Status {
	case protocol.ResultAccepted, protocol.ResultCompleted, protocol.ResultRejected, protocol.ResultFailed:
	default:
		return nil
	}
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		for id, a := range v.Reservations {
			if a.TaskID == task && a.AgentID == r.AgentID && a.ChunkIndex == r.ChunkIndex && a.Attempt == r.Attempt {
				delete(v.Reservations, id)
			}
		}
		return settleControl(v)
	})
	return err
}

// Finish serializes the small local receipt commit with commands. Network and
// content verification must already have finished before entering this method.
func (s *ControlStore) Finish(owner string, write func() error) error {
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		if !v.CanComplete() {
			return ErrControlConflict
		}
		if err := write(); err != nil {
			return err
		}
		v.Batch.Phase = "completed"
		for id, t := range v.Tasks {
			t.Phase = "completed"
			v.Tasks[id] = t
		}
		return bumpControl(v)
	})
	return err
}

func (s *ControlStore) CompleteTask(owner, task string) error {
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		t, ok := v.Tasks[task]
		if !ok {
			return errors.New("unknown task")
		}
		if t.Phase == "completed" {
			return nil
		}
		if v.Batch.Desired != "running" || v.Batch.Phase != "running" || t.Desired != "running" || t.Phase != "running" || v.InFlight(task) > 0 {
			return ErrControlConflict
		}
		t.Phase = "completed"
		v.Tasks[task] = t
		return bumpControl(v)
	})
	return err
}

// Only the runner invokes this after explicit batch recovery and an
// authenticated Receiver snapshot proves missing content. Browser commands
// cannot reopen a completed file, and a completed batch stays immutable.
func (s *ControlStore) ReopenTaskForRecovery(owner, task string) error {
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		t, ok := v.Tasks[task]
		if !ok {
			return errors.New("unknown task")
		}
		if v.Batch.Phase != "running" || v.Batch.Desired != "running" || t.Desired != "running" || v.InFlight(task) > 0 {
			return ErrControlConflict
		}
		if t.Phase != "completed" {
			return nil
		}
		t.Phase = "running"
		t.Reason = ""
		v.Tasks[task] = t
		return bumpControl(v)
	})
	return err
}
func (s *ControlStore) Pulse(owner string, now time.Time) (ControlState, error) {
	started := s.sampleClock()
	return s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		now = s.waitedNow(now, started)
		if now.Sub(v.Heartbeat) >= controlPulseInterval {
			updateControlHeartbeat(v, now)
		}
		return settleControl(v)
	})
}
func (s *ControlStore) Detach(owner string) error {
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner == owner {
			v.Heartbeat = time.Time{}
		}
		return nil
	})
	return err
}
func (s *ControlStore) Mark(owner, task, phase, reason string) error {
	_, err := s.transaction(func(v *ControlState) error {
		if v.Owner != owner {
			return errors.New("control owner changed")
		}
		if phase != "failed" && phase != "completed" {
			return errors.New("invalid terminal phase")
		}
		t := v.Batch
		if task != "" {
			t = v.Tasks[task]
		}
		if t.Phase == phase {
			return nil
		}
		if phase == "failed" && (t.Desired != "running" || v.Batch.Desired != "running" || t.Phase == "completed") {
			return nil
		}
		t.Phase = phase
		t.Reason = reason
		if phase == "failed" {
			t.Desired = "paused"
		}
		if task == "" {
			v.Batch = t
		} else {
			v.Tasks[task] = t
		}
		return bumpControl(v)
	})
	return err
}
func (v ControlState) Allows(task string) bool {
	t, ok := v.Tasks[task]
	return ok && v.Batch.Desired == "running" && v.Batch.Phase == "running" && t.Desired == "running" && t.Phase == "running"
}
func (v ControlState) CanComplete() bool {
	if v.Batch.Desired != "running" || v.Batch.Phase != "running" || v.InFlight("") > 0 {
		return false
	}
	for _, t := range v.Tasks {
		if t.Desired != "running" || (t.Phase != "running" && t.Phase != "completed") {
			return false
		}
	}
	return true
}

func (s *ControlStore) String() string { return fmt.Sprintf("batch control %s", s.plan.BatchID) }
