package qos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"sort"
	"time"

	"github.com/capstone/secure-transfer/internal/storageutil"
)

type networkTaskCheckpoint struct {
	Config  TaskConfig `json:"config"`
	Service float64    `json:"weighted_byte_service"`
}

type networkCheckpoint struct {
	Version         int                     `json:"version"`
	Binding         string                  `json:"binding"`
	Config          Config                  `json:"config"`
	Snapshot        NetworkSnapshot         `json:"snapshot"`
	Sequence        uint64                  `json:"sequence"`
	Tasks           []networkTaskCheckpoint `json:"tasks"`
	NextID          uint64                  `json:"next_permit_id"`
	CancelledGrants uint64                  `json:"cancelled_grants"`
	AgedGrants      uint64                  `json:"aged_grants"`
	UrgentRun       int                     `json:"urgent_run"`
	MAC             string                  `json:"mac"`
}

func checkpointMAC(v networkCheckpoint, key []byte) string {
	v.MAC = ""
	b, _ := json.Marshal(v)
	h := hmac.New(sha256.New, key)
	h.Write([]byte("secure-transfer/qos-network-checkpoint/v1\x00"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// ReadCheckpointSnapshot authenticates saved feedback for a status viewer.
// Eligibility/inflight describe the saved instant, not live authenticated Agent
// eligibility. Reading never applies settings or restores scheduler state.
func ReadCheckpointSnapshot(path, binding string, key []byte) (NetworkSnapshot, error) {
	if binding == "" || len(key) < 16 {
		return NetworkSnapshot{}, errors.New("network checkpoint requires plan binding and authentication key")
	}
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return NetworkSnapshot{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		return NetworkSnapshot{}, err
	}
	if len(b) > 4<<20 {
		return NetworkSnapshot{}, errors.New("network checkpoint exceeds size limit")
	}
	var v networkCheckpoint
	if err = json.Unmarshal(b, &v); err != nil {
		return NetworkSnapshot{}, err
	}
	want, _ := hex.DecodeString(checkpointMAC(v, key))
	got, err := hex.DecodeString(v.MAC)
	if err != nil || !hmac.Equal(want, got) || v.Version != 1 || v.Binding != binding {
		return NetworkSnapshot{}, errors.New("network checkpoint authentication or plan binding failed")
	}
	c, err := New(v.Config)
	if err != nil || c.network == nil || c.config != v.Config || v.Snapshot.Config != v.Config.Network || v.Snapshot.ExpectedSenderRateBytesPerSecond != v.Config.RateBytesPerSecond || len(v.Snapshot.Agents) > 4096 || len(v.Snapshot.Decisions) > 64 || v.CancelledGrants > v.NextID || v.UrgentRun < 0 || !validNetworkSavedWindow(v.Snapshot.Global, v.Config.MinInFlight, v.Config.MaxInFlight) {
		return NetworkSnapshot{}, errors.New("invalid saved network configuration, bounds or counters")
	}
	for _, saved := range v.Tasks {
		if err = c.Register(saved.Config); err != nil || !finiteNonnegative(saved.Service) {
			return NetworkSnapshot{}, errors.New("invalid saved network task budget")
		}
	}
	for id, saved := range v.Snapshot.Agents {
		if id == "" || len(id) > 128 || !validNetworkSavedWindow(saved, min(1, saved.Maximum), saved.Maximum) {
			return NetworkSnapshot{}, errors.New("invalid saved Agent network bounds or measurements")
		}
	}
	var previous uint64
	for _, d := range v.Snapshot.Decisions {
		if d.Sequence <= previous || d.Sequence > v.Sequence || d.Window < 0 || d.Window > d.Maximum || d.Maximum < d.Minimum || d.Minimum < 0 || d.Previous < 0 || (d.Scope != "global" && d.Scope != "agent") || !validNetworkMeasurement(d.Measurement) || !finiteNonnegative(d.ReferenceLatencyMS) || !finiteNonnegative(d.ReferenceBytesPerSecond) {
			return NetworkSnapshot{}, errors.New("invalid saved network decision")
		}
		previous = d.Sequence
	}
	return v.Snapshot, nil
}

// SaveCheckpoint binds feedback/configuration and fair byte service to the
// authenticated plan digest. Existing legacy scheduler checkpoints are separate
// and unchanged. No active leases, credentials or payloads are serialized.
func (c *Controller) SaveCheckpoint(path, binding string, key []byte) error {
	if binding == "" || len(key) < 16 {
		return errors.New("network checkpoint requires plan binding and authentication key")
	}
	c.mu.Lock()
	if c.network == nil {
		c.mu.Unlock()
		return errors.New("network adaptation is disabled")
	}
	v := networkCheckpoint{Version: 1, Binding: binding, Config: c.config, Snapshot: c.networkSnapshotLocked(), Sequence: c.network.sequence, NextID: c.nextID, CancelledGrants: c.cancelledGrants, AgedGrants: c.agedGrants, UrgentRun: c.urgentRun}
	for _, t := range c.tasks {
		v.Tasks = append(v.Tasks, networkTaskCheckpoint{Config: t.config, Service: t.service})
	}
	c.mu.Unlock()
	sort.Slice(v.Tasks, func(i, j int) bool { return v.Tasks[i].Config.ID < v.Tasks[j].Config.ID })
	v.MAC = checkpointMAC(v, key)
	return storageutil.WriteJSON(path, ".qos-network-", v)
}

// RestoreCheckpoint is called after registering the original task budgets and
// before granting any work. A missing checkpoint remains an explicit caller
// decision; corrupt, foreign or differently configured feedback fails closed.
// Restored windows start at their minimum with fresh verified warmup and fresh
// authenticated capacity. Historical measurements/decisions remain inspectable.
func (c *Controller) RestoreCheckpoint(path, binding string, key []byte) error {
	if binding == "" || len(key) < 16 {
		return errors.New("network checkpoint requires plan binding and authentication key")
	}
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		return err
	}
	if len(b) > 4<<20 {
		return errors.New("network checkpoint exceeds size limit")
	}
	var v networkCheckpoint
	if err = json.Unmarshal(b, &v); err != nil {
		return err
	}
	want, err := hex.DecodeString(checkpointMAC(v, key))
	if err != nil {
		return err
	}
	got, err := hex.DecodeString(v.MAC)
	if err != nil || !hmac.Equal(want, got) || v.Version != 1 || v.Binding != binding {
		return errors.New("network checkpoint authentication or plan binding failed")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network == nil || c.config != v.Config {
		return errors.New("network checkpoint configuration differs from requested immutable limits")
	}
	if len(c.permits) > 0 {
		return errors.New("cannot restore network feedback while work is active")
	}
	if len(v.Tasks) != len(c.tasks) || len(v.Snapshot.Agents) > 4096 || len(v.Snapshot.Decisions) > 64 || v.CancelledGrants > v.NextID || v.UrgentRun < 0 {
		return errors.New("invalid network checkpoint counters or task budgets")
	}
	seen := map[string]bool{}
	for _, saved := range v.Tasks {
		t := c.tasks[saved.Config.ID]
		if t == nil || seen[saved.Config.ID] || t.config != saved.Config || !finiteNonnegative(saved.Service) {
			return errors.New("network checkpoint task identity or budget differs")
		}
		seen[saved.Config.ID] = true
	}
	if v.Snapshot.Config != c.config.Network || !validNetworkSavedWindow(v.Snapshot.Global, c.config.MinInFlight, c.config.MaxInFlight) {
		return errors.New("invalid saved global network bounds or measurements")
	}
	for id, saved := range v.Snapshot.Agents {
		if id == "" || len(id) > 128 || !validNetworkSavedWindow(saved, min(1, saved.Maximum), saved.Maximum) {
			return errors.New("invalid saved Agent network bounds or measurements")
		}
	}
	for _, d := range v.Snapshot.Decisions {
		if d.Sequence > v.Sequence || d.Sequence == 0 || d.Window < 0 || d.Window > d.Maximum || d.Maximum < d.Minimum || !validNetworkMeasurement(d.Measurement) {
			return errors.New("invalid saved network decision")
		}
	}
	n := newNetworkController(c.config)
	n.paused = v.Snapshot.Paused
	n.sequence = v.Sequence
	n.decisions = append([]NetworkDecision(nil), v.Snapshot.Decisions...)
	n.global.measured = v.Snapshot.Global.Measured
	n.global.window = v.Snapshot.Global.Window
	for id, saved := range v.Snapshot.Agents {
		n.agents[id] = &networkAgent{config: AgentConfig{ID: id, Capacity: saved.Maximum}, networkWindow: networkWindow{window: saved.Window, minimum: saved.Minimum, maximum: saved.Maximum, measured: saved.Measured}}
	}
	c.network = n
	for _, saved := range v.Tasks {
		c.tasks[saved.Config.ID].service = saved.Service
	}
	c.nextID, c.cancelledGrants, c.agedGrants, c.urgentRun = v.NextID, v.CancelledGrants, v.AgedGrants, v.UrgentRun
	now := time.Now()
	c.resetNetworkFresh(&n.global, "", "checkpoint_resume_warmup", now)
	for id, a := range n.agents {
		c.resetNetworkFresh(&a.networkWindow, id, "checkpoint_resume_warmup", now)
	}
	c.window = n.global.window
	c.latencyMS = n.global.measured.LatencyMS
	c.throughput = n.global.measured.BytesPerSecond
	return nil
}

func finiteNonnegative(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
func validNetworkMeasurement(v NetworkMeasurement) bool {
	return v.VerifiedBytes >= 0 && v.FreshSamples >= 0 && finiteNonnegative(v.LatencyMS) && finiteNonnegative(v.BytesPerSecond) && finiteNonnegative(v.RateWindowMS) && finiteNonnegative(v.LossRate) && v.LossRate <= 1
}
func validNetworkSavedWindow(v NetworkWindowSnapshot, minimum, maximum int) bool {
	return maximum >= 0 && v.Minimum == minimum && v.Maximum == maximum && v.Window >= minimum && v.Window <= maximum && v.InFlight >= 0 && validNetworkMeasurement(v.Measured) && finiteNonnegative(v.ReferenceLatencyMS) && finiteNonnegative(v.ReferenceBytesPerSecond)
}
