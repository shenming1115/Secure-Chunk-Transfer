package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

const dispatchMode = "dual-trust-adaptive"

type dispatchRecord struct {
	Chunk, Attempt int
	Target, Reason string
	Trace          string // the decision trace the Coordinator emits for a published task
}

type waitRecord struct {
	Chunk  int
	Reason string
}

type passResult struct {
	published  []dispatchRecord
	waits      []waitRecord
	lastWait   time.Time
	selections int
	broke      bool
}

// dispatchPass is the selection part of one formal main-loop pass over due
// (DueTasks already ran): publishTask's decision for each due chunk with strict
// targeting, the once-per-second scheduler_wait event, MarkPublishedTo for a
// published task, and, when saturationBreak is set, the S2 break exactly as
// main.go applies it.
func dispatchPass(state *scheduler.State, due []int, now, lastWait time.Time, saturationBreak bool) passResult {
	out := passResult{lastWait: lastWait}
	for dueIndex, index := range due {
		logWait := now.Sub(out.lastWait) >= time.Second
		target, reason, _, wait := publicationDecision(state, index, now, 15*time.Second, dispatchMode, true)
		out.selections++
		if wait {
			if logWait {
				out.waits = append(out.waits, waitRecord{index, reason})
				out.lastWait = now
			}
			if saturationBreak && dispatchSaturated(state) {
				skipSaturatedSelections(state, len(due)-dueIndex-1)
				out.broke = true
				break
			}
			continue
		}
		attempt, ok := state.MarkPublishedTo(index, target, now)
		if !ok {
			continue
		}
		trace, _ := json.Marshal(state.LastDecisionTrace)
		out.published = append(out.published, dispatchRecord{index, attempt, target, reason, string(trace)})
	}
	return out
}

// stateJSON is the whole scheduler State as JSON, optionally without
// LastDecisionTrace, the only field the saturation break may change.
func stateJSON(t *testing.T, state *scheduler.State, withoutTrace bool) []byte {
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

// cloneState deep-copies state through JSON. Between passes this is faithful:
// the only unexported field (securityEvidenceAuthorized) is reset after every
// provenance call, and the json:"-" keyrings and inventory are nil here.
func cloneState(t *testing.T, state *scheduler.State, cfg scheduler.Config) *scheduler.State {
	t.Helper()
	clone := scheduler.NewStateWithConfig(len(state.Chunks), state.MaxAttempts, state.LeaseTimeout, cfg)
	if err := clone.SetPolicy(state.Policy); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stateJSON(t, state, false), clone); err != nil {
		t.Fatal(err)
	}
	return clone
}

type equivalenceCoverage struct {
	passes, comparedSelectionsOff, comparedSelectionsOn, breaks int
	exclusions, transitions                                     map[string]bool
}

// TestDispatchSaturationBreakKeepsDecisionsIdentical drives a realistic run
// through the formal loop (one pass per result, heartbeat and 250 ms tick) and,
// at every pass, runs the selection part twice from the same State: formal and
// with the S2 saturation break. Both must publish the same tasks with the same
// decision traces, emit the same scheduler_wait events, and leave the same
// State, compared in full except State.LastDecisionTrace.
//
// The two variants are compared per pass, not as two separate runs, because the
// formal scheduler is not reproducible run to run: DueTasks visits a map, so
// expired leases (and their EWMA updates) are applied in a random order.
//
// Agents: agent-a honest; agent-b honest but its heartbeats stop for 35 s;
// agent-c drops a third of its tasks (lease timeouts); agent-d returns
// authenticated hash mismatches (quarantine, then probation).
func TestDispatchSaturationBreakKeepsDecisionsIdentical(t *testing.T) {
	if testing.Short() {
		t.Skip("compares the full State twice per pass; about a minute per seed")
	}
	for _, seed := range []int64{26110201, 7, 99} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			cov := runDispatchEquivalence(t, seed)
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
			if cov.breaks == 0 || cov.comparedSelectionsOn >= cov.comparedSelectionsOff {
				t.Fatalf("break never shortened a pass: %+v", cov)
			}
			t.Logf("passes=%d selections formal=%d with break=%d breaks=%d", cov.passes, cov.comparedSelectionsOff, cov.comparedSelectionsOn, cov.breaks)
		})
	}
}

func runDispatchEquivalence(t *testing.T, seed int64) equivalenceCoverage {
	t.Helper()
	const chunks = 384
	m := equivalenceManifest(chunks)
	cfg := scheduler.DefaultConfig()
	cfg.MaxInFlightPerAgent = 2
	state := scheduler.NewStateWithConfig(chunks, 8, 2*time.Second, cfg)
	if err := state.SetPolicy(schedulerPolicyForMode(dispatchMode)); err != nil {
		t.Fatal(err)
	}
	start := time.Unix(2_000_000, 0)
	clock := start
	rng := rand.New(rand.NewSource(seed))
	agents := []string{"agent-a", "agent-b", "agent-c", "agent-d"}
	cov := equivalenceCoverage{exclusions: map[string]bool{}, transitions: map[string]bool{}}

	type inflight struct {
		chunk, attempt int
		agent          string
		at             time.Time
		drop           bool
	}
	var pending []inflight
	heartbeat := func(agent string) {
		n := 0
		for _, p := range pending {
			if p.agent == agent && !p.drop {
				n++
			}
		}
		state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: agent, Status: "ready", InFlight: n, Capacity: 2, MaxConcurrency: 2}, clock)
	}
	for _, id := range agents {
		heartbeat(id)
	}

	lastWait := time.Time{}
	pass := func() {
		cov.passes++
		due := state.DueTasks(clock)
		sort.Ints(due)
		withBreak := cloneState(t, state, cfg)
		if !reflect.DeepEqual(stateJSON(t, state, false), stateJSON(t, withBreak, false)) {
			t.Fatalf("pass %d: State clone is not faithful", cov.passes)
		}
		formal := dispatchPass(state, due, clock, lastWait, false)
		broken := dispatchPass(withBreak, due, clock, lastWait, true)
		cov.comparedSelectionsOff += formal.selections
		cov.comparedSelectionsOn += broken.selections
		if broken.broke {
			cov.breaks++
		}
		if !reflect.DeepEqual(formal.published, broken.published) || !reflect.DeepEqual(formal.waits, broken.waits) || !formal.lastWait.Equal(broken.lastWait) {
			t.Fatalf("pass %d at %s: decisions or scheduler_wait events differ:\nformal=%+v %+v\nbreak =%+v %+v", cov.passes, clock.Sub(start), formal.published, formal.waits, broken.published, broken.waits)
		}
		if a, b := stateJSON(t, state, true), stateJSON(t, withBreak, true); !reflect.DeepEqual(a, b) {
			t.Fatalf("pass %d at %s: State (without LastDecisionTrace) differs", cov.passes, clock.Sub(start))
		}
		for _, c := range state.LastDecisionTrace.Candidates {
			cov.exclusions[c.Exclusion] = true
		}
		lastWait = formal.lastWait
		for _, d := range formal.published {
			delay := time.Duration(150+rng.Intn(500)) * time.Millisecond
			drop := d.Target == "agent-c" && rng.Intn(3) == 0
			pending = append(pending, inflight{d.Chunk, d.Attempt, d.Target, clock.Add(delay), drop})
		}
	}

	nextTick, nextHeartbeat := clock, clock
	for step := 0; step < 40000 && state.TerminalCount() < chunks; step++ {
		clock = clock.Add(50 * time.Millisecond)
		elapsed := clock.Sub(start)
		var next []inflight
		var arrived []inflight
		for _, p := range pending {
			switch {
			case p.at.After(clock):
				next = append(next, p)
			case p.drop:
				// Dropped: no result; the lease times out in DueTasks.
			default:
				arrived = append(arrived, p)
			}
		}
		pending = next
		for _, p := range arrived {
			status, receiverStatus, reason := protocol.ResultCompleted, protocol.ResultAccepted, ""
			if p.agent == "agent-d" && rng.Intn(2) == 0 {
				status, receiverStatus, reason = protocol.ResultRejected, protocol.ResultRejected, "hash_mismatch"
			}
			result := protocol.ChunkResult{FileID: m.FileID, SessionID: m.SessionID, ChunkIndex: p.chunk, AgentID: p.agent, Attempt: p.attempt, Status: status, ReceiverStatus: string(receiverStatus), ReceiverReason: reason, Receipt: equivalenceReceipt(m, p.chunk, p.attempt, p.agent, receiverStatus, reason), DurationMS: 50}
			_ = state.ApplyVerifiedResult(result, m, []byte(equivalenceSecret), clock)
			pass() // the Coordinator loops once per result
		}
		if !clock.Before(nextHeartbeat) {
			for _, id := range agents {
				// agent-b's heartbeats stop between 5 s and 40 s (TTL 15 s).
				if id == "agent-b" && elapsed >= 5*time.Second && elapsed < 40*time.Second {
					continue
				}
				heartbeat(id)
				pass()
			}
			nextHeartbeat = nextHeartbeat.Add(2 * time.Second)
		}
		if !clock.Before(nextTick) {
			pass()
			nextTick = nextTick.Add(250 * time.Millisecond)
		}
	}
	if state.TerminalCount() != chunks {
		t.Fatalf("simulation did not finish: terminal=%d", state.TerminalCount())
	}
	for _, stats := range state.Agents {
		for _, tr := range stats.Transitions {
			cov.transitions[string(tr.To)] = true
		}
	}
	return cov
}

func TestDispatchSaturatedRequiresEveryAgentExcludedAtAgentLevel(t *testing.T) {
	state := scheduler.NewState(4)
	set := func(candidates ...scheduler.CandidateDecision) bool {
		state.LastDecisionTrace.Candidates = candidates
		return dispatchSaturated(state)
	}
	busy := scheduler.CandidateDecision{AgentID: "a", Exclusion: "capacity_exhausted"}
	expired := scheduler.CandidateDecision{AgentID: "b", Exclusion: "heartbeat_expired"}
	quarantined := scheduler.CandidateDecision{AgentID: "c", Exclusion: "quarantined"}
	if !set(busy, expired, quarantined) || !set() {
		t.Fatal("all Agents excluded at Agent level (or no Agents) must saturate")
	}
	for _, other := range []scheduler.CandidateDecision{
		{AgentID: "c", Eligible: true, SelectionPool: "fallback"},
		{AgentID: "c", Exclusion: "chunk_exceeds_capability"},
		{AgentID: "c", Exclusion: "requested_replica_unavailable"},
		{AgentID: "c", Exclusion: "trusted_inventory_missing"},
	} {
		if set(busy, other) {
			t.Fatalf("%+v must keep the pass going", other)
		}
	}
}

func TestSkipSaturatedSelectionsAdvancesSelectionCount(t *testing.T) {
	state := scheduler.NewState(4)
	state.SelectionCount = 7
	skipSaturatedSelections(state, 5)
	if state.SelectionCount != 12 {
		t.Fatalf("SelectionCount = %d, want 12", state.SelectionCount)
	}
}
