package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/nats-io/nats.go"
)

const f2Mode = schedulingModeDualTrustAdaptive

var f2Agents = []string{"agent-a", "agent-b", "agent-c", "agent-d"}

// f2StateJSON is one lane's whole scheduler State as JSON, optionally without
// LastDecisionTrace, the only field the saturation break may change.
func f2StateJSON(t *testing.T, state *scheduler.State, withoutTrace bool) []byte {
	t.Helper()
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if !withoutTrace {
		return raw
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["LastDecisionTrace"]; !ok {
		t.Fatal("State JSON has no LastDecisionTrace field to exclude")
	}
	delete(fields, "LastDecisionTrace")
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func f2NewState(m *manifest.Manifest, cfg scheduler.Config) *scheduler.State {
	state := scheduler.NewStateWithConfig(m.TotalChunks, 8, 2*time.Second, cfg)
	_ = state.SetPolicy(schedulerPolicyForMode(f2Mode))
	for i, chunk := range m.Chunks {
		state.Chunks[i].ExpectedSize = chunk.Size
	}
	state.ConfigurePlacement(m)
	return state
}

// f2CloneLanes deep-copies every lane (State through JSON, then the one shared
// Agent ledger re-shared) with the loop-owned lane fields a pass reads.
func f2CloneLanes(t *testing.T, lanes []*receiverLane, m *manifest.Manifest, cfg scheduler.Config) []*receiverLane {
	t.Helper()
	out := make([]*receiverLane, len(lanes))
	for i, lane := range lanes {
		state := f2NewState(m, cfg)
		if err := json.Unmarshal(f2StateJSON(t, lane.State, false), state); err != nil {
			t.Fatal(err)
		}
		clone := &receiverLane{ID: lane.ID, URL: lane.URL, State: state, Status: lane.Status, Reason: lane.Reason, FinalHash: lane.FinalHash,
			probeReady: lane.probeReady, probeGeneration: lane.probeGeneration, lastProbeSequence: lane.lastProbeSequence}
		clone.unreachableSince.Store(lane.unreachableSince.Load())
		out[i] = clone
	}
	shareAgentLedger(out)
	for i := range lanes {
		if !reflect.DeepEqual(f2StateJSON(t, lanes[i].State, false), f2StateJSON(t, out[i].State, false)) {
			t.Fatalf("lane %s: State clone is not faithful", lanes[i].ID)
		}
	}
	return out
}

// f2Due builds each lane's due work as runMultiReceiver does before a pass.
func f2Due(lanes []*receiverLane, m *manifest.Manifest, now time.Time) map[*receiverLane][]int {
	due := make(map[*receiverLane][]int, len(lanes))
	for _, lane := range lanes {
		if lane.done() || lane.State.TerminalCount() == m.TotalChunks {
			continue
		}
		tasks := lane.State.DueTasks(now)
		if !lane.probeReady || lane.paused() {
			continue
		}
		sort.Ints(tasks)
		due[lane] = tasks
	}
	return due
}

type f2Recorded struct {
	lane  string
	event transfermetrics.Event
}

// f2EventKey drops the decision latency, the only wall-clock field of an event.
func f2EventKey(t *testing.T, rec f2Recorded) string {
	t.Helper()
	event := rec.event
	metrics := map[string]any{}
	for key, value := range event.Metrics {
		if key != "scheduler_decision_us" {
			metrics[key] = value
		}
	}
	event.Metrics = metrics
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return rec.lane + "|" + string(raw)
}

type f2Coverage struct {
	passes, breaks, skipped, pausedMidPass int
	laneFailed                             bool
	exclusions, transitions                map[string]bool
}

// f2Scenario is the shared seeded multi-receiver run: three lanes on one Agent
// ledger, agent-a honest, agent-b's heartbeats stop for 35 s (TTL 15 s),
// agent-c drops a third of its tasks (lease timeouts), agent-d returns
// authenticated hash mismatches (quarantine, then probation), and lane r3 fails
// as receiver_unreachable at 12 s. pass runs one Coordinator publication pass;
// persist is the per-event checkpoint call of runMultiReceiver.
type f2Scenario struct {
	t       *testing.T
	m       *manifest.Manifest
	secret  []byte
	cfg     scheduler.Config
	lanes   []*receiverLane
	clock   time.Time
	start   time.Time
	rng     *rand.Rand
	pending []f2Inflight
}

type f2Inflight struct {
	lane           *receiverLane
	chunk, attempt int
	agent          string
	at             time.Time
	drop           bool
}

func newF2Scenario(t *testing.T, seed int64) *f2Scenario {
	t.Helper()
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	cfg := scheduler.DefaultConfig()
	cfg.MaxInFlightPerAgent = 2
	lanes := newReceiverLanes([]laneSpec{{ID: "r1", URL: "http://r1"}, {ID: "r2", URL: "http://r2"}, {ID: "r3", URL: "http://r3"}},
		func() *scheduler.State { return f2NewState(m, cfg) }, "")
	for _, lane := range lanes {
		lane.probeReady = true
	}
	start := time.Now().UTC().Truncate(time.Hour)
	s := &f2Scenario{t: t, m: m, secret: secret, cfg: cfg, lanes: lanes, clock: start, start: start, rng: rand.New(rand.NewSource(seed))}
	for _, id := range f2Agents {
		s.heartbeat(id)
	}
	return s
}

func (s *f2Scenario) heartbeat(agent string) {
	n := 0
	for _, p := range s.pending {
		if p.agent == agent && !p.drop {
			n++
		}
	}
	s.lanes[0].State.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: agent, Status: "ready", InFlight: n, Capacity: 2, MaxConcurrency: 2, Timestamp: s.clock}, s.clock)
}

func (s *f2Scenario) finished() bool {
	for _, lane := range s.lanes {
		if !lane.done() && lane.State.TerminalCount() < s.m.TotalChunks {
			return false
		}
	}
	return true
}

// run drives the loop: one pass per result, per heartbeat and per 250 ms tick.
// pass returns the assignment events it published (lane, chunk, attempt, agent).
func (s *f2Scenario) run(pass func() []f2Recorded, persist func(*receiverLane), cov *f2Coverage) {
	nextTick, nextHeartbeat := s.clock, s.clock
	for step := 0; step < 40000 && !s.finished(); step++ {
		s.clock = s.clock.Add(50 * time.Millisecond)
		elapsed := s.clock.Sub(s.start)
		if elapsed >= 12*time.Second && !s.lanes[2].done() {
			failLane(s.lanes[2], "receiver_unreachable")
			persist(s.lanes[2])
			cov.laneFailed = true
		}
		var next, arrived []f2Inflight
		for _, p := range s.pending {
			switch {
			case p.at.After(s.clock):
				next = append(next, p)
			case p.drop || p.lane.done():
				// No result (the lease times out), or the lane already ended.
			default:
				arrived = append(arrived, p)
			}
		}
		s.pending = next
		for _, p := range arrived {
			status, reason := protocol.ResultCompleted, ""
			if p.agent == "agent-d" && s.rng.Intn(2) == 0 {
				status, reason = protocol.ResultRejected, string(protocol.RejectHashMismatch)
			}
			result := signedLaneResult(s.m, s.secret, p.lane, p.chunk, p.attempt, p.agent, status, reason)
			result.StartedAt, result.CompletedAt = s.clock, s.clock
			_ = p.lane.State.ApplyVerifiedResult(result, s.m, s.secret, s.clock)
			persist(p.lane)
			s.schedule(pass())
		}
		if !s.clock.Before(nextHeartbeat) {
			for _, id := range f2Agents {
				if id == "agent-b" && elapsed >= 5*time.Second && elapsed < 40*time.Second {
					continue
				}
				s.heartbeat(id)
				s.schedule(pass())
			}
			nextHeartbeat = nextHeartbeat.Add(2 * time.Second)
		}
		if !s.clock.Before(nextTick) {
			s.schedule(pass())
			nextTick = nextTick.Add(250 * time.Millisecond)
		}
	}
	if !s.finished() {
		s.t.Fatal("simulation did not finish")
	}
	for _, stats := range s.lanes[0].State.Agents {
		for _, tr := range stats.Transitions {
			cov.transitions[string(tr.To)] = true
		}
	}
}

func (s *f2Scenario) schedule(published []f2Recorded) {
	byID := map[string]*receiverLane{}
	for _, lane := range s.lanes {
		byID[lane.ID] = lane
	}
	for _, rec := range published {
		if rec.event.Type != "assignment" {
			continue
		}
		delay := time.Duration(150+s.rng.Intn(500)) * time.Millisecond
		drop := rec.event.AgentID == "agent-c" && s.rng.Intn(3) == 0
		s.pending = append(s.pending, f2Inflight{byID[rec.lane], rec.event.ChunkIndex, rec.event.Attempt, rec.event.AgentID, s.clock.Add(delay), drop})
	}
}

func f2Options(m *manifest.Manifest, secret []byte, nc *nats.Conn, saturationBreak bool) multiReceiverOptions {
	return multiReceiverOptions{m: m, secret: secret, nc: nc, mode: f2Mode, senderURL: "http://sender", strictTargeting: true,
		maxInFlightPerLane: 3, agentHeartbeatTTL: 15 * time.Second, dispatchSaturationBreak: saturationBreak}
}

func f2Connect(t *testing.T) *nats.Conn {
	t.Helper()
	nc, err := nats.Connect(startTestNATS(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// TestMultiDispatchSaturationBreakKeepsDecisionsIdentical runs every pass of a
// seeded three-lane run twice from the same lanes, through the real
// publishDueLaneTasks/publishLaneTask: formal, and with the saturation break.
// Both must publish the same tasks with the same decision traces, emit the same
// scheduler_wait events, leave the same lastSchedulerWait and the same State in
// every lane, compared in full except State.LastDecisionTrace, and the same
// lane status. Some passes pause lane r2 from inside drainProbes, as a probe
// result applied mid-pass does, so the skipped-selection replay is exercised
// against a lane that stops admitting work part-way through.
//
// Per-pass comparison, as on S2: DueTasks applies expired leases in map order,
// so two whole runs are not reproducible.
func TestMultiDispatchSaturationBreakKeepsDecisionsIdentical(t *testing.T) {
	if testing.Short() {
		t.Skip("compares every lane's full State twice per pass")
	}
	nc := f2Connect(t)
	for _, seed := range []int64{26110301, 7, 99} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			cov := f2Coverage{exclusions: map[string]bool{}, transitions: map[string]bool{}}
			s := newF2Scenario(t, seed)
			var observed []int
			saturationBreakObserved = func(skipped int) { observed = append(observed, skipped) }
			t.Cleanup(func() { saturationBreakObserved = nil })
			var lastWait time.Time
			pass := func() []f2Recorded {
				cov.passes++
				due := f2Due(s.lanes, s.m, s.clock)
				withBreak := f2CloneLanes(t, s.lanes, s.m, s.cfg)
				breakDue := map[*receiverLane][]int{}
				for i, lane := range s.lanes {
					if tasks, ok := due[lane]; ok {
						breakDue[withBreak[i]] = append([]int(nil), tasks...)
					}
				}
				pauseAt := 0
				if cov.passes%17 == 3 && !s.lanes[1].done() {
					pauseAt = 2 + s.rng.Intn(4)
				}
				drainer := func(lanes []*receiverLane) func() {
					calls := 0
					return func() {
						calls++
						if pauseAt > 0 && calls == pauseAt {
							lanes[1].unreachableSince.Store(s.clock.UnixNano())
						}
					}
				}
				var formal, broken []f2Recorded
				emitter := func(out *[]f2Recorded) func(*receiverLane, transfermetrics.Event) {
					return func(lane *receiverLane, event transfermetrics.Event) {
						*out = append(*out, f2Recorded{lane.ID, event})
					}
				}
				formalWait, breakWait := lastWait, lastWait
				publishDueLaneTasks(f2Options(s.m, s.secret, nc, false), s.lanes, due, s.clock, &formalWait, drainer(s.lanes), func(*receiverLane) {}, emitter(&formal))
				before := len(observed)
				publishDueLaneTasks(f2Options(s.m, s.secret, nc, true), withBreak, breakDue, s.clock, &breakWait, drainer(withBreak), func(*receiverLane) {}, emitter(&broken))
				if len(observed) > before {
					cov.breaks++
					cov.skipped += observed[len(observed)-1]
					if pauseAt > 0 {
						cov.pausedMidPass++
					}
				}
				if len(formal) != len(broken) {
					t.Fatalf("pass %d: %d events formal, %d with break", cov.passes, len(formal), len(broken))
				}
				for i := range formal {
					if a, b := f2EventKey(t, formal[i]), f2EventKey(t, broken[i]); a != b {
						t.Fatalf("pass %d event %d differs:\nformal=%s\nbreak =%s", cov.passes, i, a, b)
					}
				}
				if !formalWait.Equal(breakWait) {
					t.Fatalf("pass %d: lastSchedulerWait differs", cov.passes)
				}
				for i, lane := range s.lanes {
					if a, b := f2StateJSON(t, lane.State, true), f2StateJSON(t, withBreak[i].State, true); !reflect.DeepEqual(a, b) {
						t.Fatalf("pass %d lane %s: State (without LastDecisionTrace) differs", cov.passes, lane.ID)
					}
					if lane.Status != withBreak[i].Status || lane.paused() != withBreak[i].paused() {
						t.Fatalf("pass %d lane %s: lane status differs", cov.passes, lane.ID)
					}
					for _, c := range lane.State.LastDecisionTrace.Candidates {
						cov.exclusions[c.Exclusion] = true
					}
				}
				lastWait = formalWait
				s.lanes[1].unreachableSince.Store(0) // the injected pause lasts one pass
				return formal
			}
			s.run(pass, func(*receiverLane) {}, &cov)
			for _, exclusion := range []string{"capacity_exhausted", "heartbeat_expired", "quarantined", "probation_inflight_limit"} {
				if !cov.exclusions[exclusion] {
					t.Errorf("scenario not exercised: no %s exclusion", exclusion)
				}
			}
			for _, state := range []string{"quarantined", "probation"} {
				if !cov.transitions[state] {
					t.Errorf("scenario not exercised: no transition to %s (saw %v)", state, cov.transitions)
				}
			}
			if !cov.laneFailed || cov.breaks == 0 || cov.skipped == 0 || cov.pausedMidPass == 0 {
				t.Fatalf("break or lane scenarios not exercised: %+v", cov)
			}
			t.Logf("passes=%d breaks=%d selections skipped=%d breaks in mid-pass-pause passes=%d", cov.passes, cov.breaks, cov.skipped, cov.pausedMidPass)
		})
	}
}

type f2Outcome struct {
	SecurityTrust, OperationalReliability, PerformanceScore float64
	Quarantined, Suspicious                                 bool
	Completed, Rejected, Timeout                            int
}

type f2Run struct {
	decisions []string
	agents    map[string]f2Outcome
	counters  map[string][3]int
	saves     int
	events    int
}

// f2CheckpointRun is one whole seeded run with real authenticated lane
// checkpoints written through the laneCheckpointer at every point
// runMultiReceiver calls persistEvent (timeouts are folded into the following
// pass here; results and assignments are per event), plus the exit saves.
func f2CheckpointRun(t *testing.T, nc *nats.Conn, interval time.Duration, seed int64) f2Run {
	t.Helper()
	s := newF2Scenario(t, seed)
	dir := t.TempDir()
	for _, lane := range s.lanes {
		lane.CheckpointPath = filepath.Join(dir, "checkpoint.json."+lane.ID)
		lane.Checkpoint = scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(s.m), Lifecycle: "active", ExpiresAt: time.Now().Add(time.Hour), AuthKey: s.secret}
	}
	out := f2Run{agents: map[string]f2Outcome{}, counters: map[string][3]int{}}
	save := func(lane *receiverLane) {
		out.saves++
		if err := scheduler.SaveCheckpointWithMetadata(lane.CheckpointPath, s.m.FileID, s.m.SessionID, lane.State, lane.Checkpoint); err != nil {
			t.Fatal(err)
		}
	}
	checkpoints := newLaneCheckpointer(interval, s.m.TotalChunks, save)
	persistEvent := func(lane *receiverLane) { out.events++; checkpoints.persist(lane, s.clock) }
	var lastWait time.Time
	pass := func() []f2Recorded {
		var events []f2Recorded
		due := f2Due(s.lanes, s.m, s.clock)
		publishDueLaneTasks(f2Options(s.m, s.secret, nc, false), s.lanes, due, s.clock, &lastWait, func() {}, persistEvent,
			func(lane *receiverLane, event transfermetrics.Event) { events = append(events, f2Recorded{lane.ID, event}) })
		for _, rec := range events {
			if rec.event.Type == "assignment" {
				out.decisions = append(out.decisions, fmt.Sprintf("%s|%d|%d|%s|%s", rec.lane, rec.event.ChunkIndex, rec.event.Attempt, rec.event.AgentID, rec.event.Reason))
			}
		}
		return events
	}
	cov := f2Coverage{exclusions: map[string]bool{}, transitions: map[string]bool{}}
	s.run(pass, persistEvent, &cov)
	for _, lane := range s.lanes {
		save(lane) // exit save, as after runMultiReceiver's main loop
		out.counters[lane.ID] = [3]int{lane.State.Timeouts, lane.State.Requeues, lane.State.MaxAttemptFailures}
		loaded, err := scheduler.LoadCheckpointWithMetadata(lane.CheckpointPath, s.m.FileID, s.m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(s.m), AuthKey: s.secret})
		if err != nil || loaded.TerminalCount() != lane.State.TerminalCount() {
			t.Fatalf("lane %s: exit checkpoint not current: err=%v", lane.ID, err)
		}
	}
	for id, stats := range s.lanes[0].State.Agents {
		out.agents[id] = f2Outcome{stats.SecurityTrust, stats.OperationalReliability, stats.PerformanceScore, stats.Quarantined, stats.Suspicious, stats.Completed, stats.Rejected, stats.Timeout}
	}
	if !cov.laneFailed {
		t.Fatal("lane failure not exercised")
	}
	return out
}

func TestMultiCheckpointThrottleKeepsSchedulingDecisionsIdentical(t *testing.T) {
	if testing.Short() {
		t.Skip("two full seeded runs with real checkpoints per seed")
	}
	nc := f2Connect(t)
	for _, seed := range []int64{26110301, 1, 42} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			every := f2CheckpointRun(t, nc, 0, seed)
			throttled := f2CheckpointRun(t, nc, time.Second, seed)
			if every.saves != every.events+3 {
				t.Fatalf("throttle off skipped saves: saves=%d events=%d", every.saves, every.events)
			}
			if throttled.saves >= every.saves/2 {
				t.Fatalf("throttle did not reduce saves enough to be exercised: %d vs %d", throttled.saves, every.saves)
			}
			if !reflect.DeepEqual(every.decisions, throttled.decisions) {
				t.Fatal("scheduling decision sequence differs with the checkpoint throttle on")
			}
			if !reflect.DeepEqual(every.agents, throttled.agents) {
				t.Fatalf("agent trust differs:\noff=%+v\non=%+v", every.agents, throttled.agents)
			}
			if !reflect.DeepEqual(every.counters, throttled.counters) {
				t.Fatalf("lane counters differ: off=%v on=%v", every.counters, throttled.counters)
			}
			if every.agents["agent-d"].Rejected == 0 || every.counters["r1"][0] == 0 {
				t.Fatalf("simulation did not exercise security and timeout evidence: %+v %v", every.agents, every.counters)
			}
			t.Logf("saves every=%d throttled=%d decisions=%d", every.saves, throttled.saves, len(every.decisions))
		})
	}
}

func TestMultiDispatchSaturatedRequiresEveryAgentExcludedAtAgentLevel(t *testing.T) {
	trace := func(candidates ...scheduler.CandidateDecision) bool {
		return dispatchSaturatedTrace(scheduler.CausalDecisionTrace{Candidates: candidates})
	}
	busy := scheduler.CandidateDecision{AgentID: "a", Exclusion: "capacity_exhausted"}
	expired := scheduler.CandidateDecision{AgentID: "b", Exclusion: "heartbeat_expired"}
	quarantined := scheduler.CandidateDecision{AgentID: "c", Exclusion: "quarantined"}
	if !trace(busy, expired, quarantined) || !trace() {
		t.Fatal("all Agents excluded at Agent level (or no Agents) must saturate")
	}
	for _, other := range []scheduler.CandidateDecision{
		{AgentID: "c", Eligible: true, SelectionPool: "fallback"},
		{AgentID: "c", Exclusion: "chunk_exceeds_capability"},
		{AgentID: "c", Exclusion: "requested_replica_unavailable"},
		{AgentID: "c", Exclusion: "trusted_inventory_missing"},
	} {
		if trace(busy, other) {
			t.Fatalf("%+v must keep the pass going", other)
		}
	}
}

// The replay of skipped items keeps drainProbes and admission per item: a lane
// paused by a probe mid-replay, a lane at its in-flight cap and a done lane
// gain no selection; the others gain one per item that would have selected.
func TestSkipSaturatedLaneSelectionsReplaysAdmissionPerLane(t *testing.T) {
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	lanes := testLanes(m, "r1", "r2", "r3")
	for _, lane := range lanes {
		lane.State.SelectionCount = 10
	}
	failLane(lanes[2], "receiver_unreachable")
	rest := []laneTask{{lanes[0], 1}, {lanes[1], 1}, {lanes[2], 1}, {lanes[0], 2}, {lanes[1], 2}, {lanes[0], 3}}
	drains := 0
	drain := func() {
		drains++
		if drains == 4 {
			lanes[1].unreachableSince.Store(time.Now().UnixNano())
		}
	}
	var got int
	saturationBreakObserved = func(skipped int) { got = skipped }
	t.Cleanup(func() { saturationBreakObserved = nil })
	skipSaturatedLaneSelections(multiReceiverOptions{maxInFlightPerLane: 3}, lanes, rest, drain)
	if drains != len(rest) {
		t.Fatalf("drainProbes ran %d times, want one per remaining item (%d)", drains, len(rest))
	}
	if lanes[0].State.SelectionCount != 13 || lanes[1].State.SelectionCount != 11 || lanes[2].State.SelectionCount != 10 || got != 4 {
		t.Fatalf("selection counts r1=%d r2=%d r3=%d skipped=%d", lanes[0].State.SelectionCount, lanes[1].State.SelectionCount, lanes[2].State.SelectionCount, got)
	}
}

func TestLaneCheckpointerForcesTerminalSaves(t *testing.T) {
	secret := []byte("public-test-secret")
	m := invariantTestManifest(t, secret)
	lanes := testLanes(m, "r1", "r2")
	saves := map[string]int{}
	c := newLaneCheckpointer(time.Second, m.TotalChunks, func(lane *receiverLane) { saves[lane.ID]++ })
	now := time.Now()
	for i := 0; i < 5; i++ {
		c.persist(lanes[0], now.Add(time.Duration(i)*100*time.Millisecond))
		c.persist(lanes[1], now.Add(time.Duration(i)*100*time.Millisecond))
	}
	if saves["r1"] != 1 || saves["r2"] != 1 {
		t.Fatalf("per-lane throttle: %v", saves)
	}
	c.persist(lanes[0], now.Add(1100*time.Millisecond))
	failLane(lanes[1], "receiver_unreachable")
	c.persist(lanes[1], now.Add(200*time.Millisecond))
	if saves["r1"] != 2 || saves["r2"] != 2 {
		t.Fatalf("interval elapsed / done lane must save: %v", saves)
	}
	completeLaneLocally(lanes[0], "a1")
	c.persist(lanes[0], now.Add(1200*time.Millisecond))
	if saves["r1"] != 3 {
		t.Fatalf("terminal lane must save: %v", saves)
	}
	off := newLaneCheckpointer(0, m.TotalChunks, func(lane *receiverLane) { saves["off"]++ })
	for i := 0; i < 4; i++ {
		off.persist(lanes[0], now)
	}
	if saves["off"] != 4 {
		t.Fatalf("interval 0 must save every event: %v", saves)
	}
}

func TestMultiOptimizationFlagsDefaultOff(t *testing.T) {
	o := multiReceiverOptions{}
	applyMultiOptimizationFlags(&o)
	if o.checkpointMinInterval != 0 || o.dispatchSaturationBreak {
		t.Fatalf("defaults must be off: %+v", o)
	}
	for name, want := range map[string]string{"checkpoint-min-interval": "0s", "dispatch-saturation-break": "false"} {
		if got := flag.Lookup(name).DefValue; got != want {
			t.Fatalf("-%s default %q, want %q", name, got, want)
		}
	}
}
