package main

import (
	"reflect"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

var rrAgents = []string{"agent-a", "agent-b", "agent-c", "agent-d"}

func roundRobinState(t *testing.T, mode string, chunks int) (*scheduler.State, time.Time) {
	t.Helper()
	cfg := scheduler.DefaultConfig()
	cfg.MaxInFlightPerAgent = 2
	if err := applyS2ModeConfig(&cfg, mode); err != nil {
		t.Fatal(err)
	}
	state := scheduler.NewStateWithConfig(chunks, 8, 2*time.Second, cfg)
	if err := state.SetPolicy(schedulerPolicyForMode(mode)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(3_000_000, 0)
	for _, id := range rrAgents {
		state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Status: "ready", Capacity: 2, MaxConcurrency: 2}, now)
	}
	plan, err := parseRoundRobinAgents("agent-a, agent-b,agent-c ,agent-d")
	if err != nil {
		t.Fatal(err)
	}
	activeRoundRobin = plan
	t.Cleanup(func() { activeRoundRobin = nil })
	return state, now
}

// dispatchAll runs one formal dispatch pass in mode over the sorted due chunks
// and returns chunk -> target for the published ones.
func dispatchAll(t *testing.T, state *scheduler.State, mode string, now time.Time) map[int]string {
	t.Helper()
	assigned := map[int]string{}
	due := state.DueTasks(now)
	sortInts(due)
	for _, index := range due {
		target, _, _, wait := publicationDecision(state, index, now, 15*time.Second, mode, true)
		if wait {
			continue
		}
		if _, ok := state.MarkPublishedTo(index, target, now); !ok {
			t.Fatalf("chunk %d not publishable", index)
		}
		assigned[index] = target
	}
	return assigned
}

func sortInts(xs []int) {
	for i := 1; i < len(xs); i++ {
		for j := i; j > 0 && xs[j] < xs[j-1]; j-- {
			xs[j], xs[j-1] = xs[j-1], xs[j]
		}
	}
}

func TestStaticRoundRobinFixedPartitionWithoutGlobalBlocking(t *testing.T) {
	state, now := roundRobinState(t, schedulingModeStaticRoundRobin, 16)
	// agent-b is busy: its chunks wait, everyone else's proceed in the same pass.
	state.Agents["agent-b"].HeartbeatInFlight = 2
	got := dispatchAll(t, state, schedulingModeStaticRoundRobin, now)
	want := map[int]string{0: "agent-a", 2: "agent-c", 3: "agent-d", 4: "agent-a", 6: "agent-c", 7: "agent-d"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("first pass = %v, want %v (k mod n, capacity 2, agent-b's chunks waiting)", got, want)
	}
	if state.LastDecisionTrace.SelectionCriterion != schedulingModeStaticRoundRobin || state.LastDecisionTrace.PolicyVersion != "s2-static-round-robin-v1" {
		t.Fatalf("decision trace = %+v", state.LastDecisionTrace)
	}
}

func TestStaticRoundRobinRetryRule(t *testing.T) {
	state, now := roundRobinState(t, schedulingModeStaticRoundRobin, 8)
	// Chunk 5 (agent-b) was published once and failed; its first retry goes to
	// ((5+1) mod 4) = agent-c, its second to agent-d.
	for attempt, want := range []string{"agent-b", "agent-c", "agent-d"} {
		target, reason, targeted := activeRoundRobin.selectRoundRobin(state, 5, now, 15*time.Second, schedulingModeStaticRoundRobin)
		if !targeted || target != want || reason != "static_partition" {
			t.Fatalf("attempt %d: target %q (%s), want %q", attempt+1, target, reason, want)
		}
		if _, ok := state.MarkPublishedTo(5, target, now); !ok {
			t.Fatal("not publishable")
		}
		state.Chunks[5].State = scheduler.StatePending // the attempt failed
		state.Agents[target].ActiveAssignments = 0
	}
}

func TestStaticRoundRobinIgnoresTrustAndQuarantine(t *testing.T) {
	state, now := roundRobinState(t, schedulingModeStaticRoundRobin, 4)
	evil := state.Agents["agent-c"]
	evil.SecurityTrust, evil.OperationalReliability, evil.Quarantined, evil.QuarantinedUntil = 0.01, 0.01, true, now.Add(time.Hour)
	if target, _, _ := activeRoundRobin.selectRoundRobin(state, 2, now, 15*time.Second, schedulingModeStaticRoundRobin); target != "agent-c" {
		t.Fatalf("static partition moved chunk 2 to %q because of trust state", target)
	}
	if state.Config.EnableQuarantine {
		t.Fatal("round-robin modes must not quarantine")
	}
}

func TestStaticRoundRobinWaitsForExpiredHeartbeat(t *testing.T) {
	state, now := roundRobinState(t, schedulingModeStaticRoundRobin, 4)
	later := now.Add(20 * time.Second) // agent-b's heartbeat (TTL 15 s) expired
	for _, id := range []string{"agent-a", "agent-c", "agent-d"} {
		state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: id, Status: "ready", Capacity: 2, MaxConcurrency: 2}, later)
	}
	if _, reason, targeted := activeRoundRobin.selectRoundRobin(state, 1, later, 15*time.Second, schedulingModeStaticRoundRobin); targeted || reason != "static_partition_agent_busy" {
		t.Fatalf("chunk 1 of an unavailable agent-b: targeted=%t reason=%s", targeted, reason)
	}
}

func TestGreedyRoundRobinSkipsBusyAgents(t *testing.T) {
	state, now := roundRobinState(t, schedulingModeGreedyRoundRobin, 16)
	state.Agents["agent-b"].HeartbeatInFlight = 2
	got := dispatchAll(t, state, schedulingModeGreedyRoundRobin, now)
	want := map[int]string{0: "agent-a", 1: "agent-c", 2: "agent-d", 3: "agent-a", 4: "agent-c", 5: "agent-d"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("greedy pass = %v, want %v (rotation skipping busy agent-b)", got, want)
	}
}

func TestSaturationBreakNeverAppliesToRoundRobin(t *testing.T) {
	for _, mode := range []string{schedulingModeStaticRoundRobin, schedulingModeGreedyRoundRobin} {
		if saturationBreakApplies(mode) {
			t.Fatalf("%s: a round-robin wait must not end the pass", mode)
		}
	}
	for _, mode := range []string{schedulingModeDualTrustAdaptive, schedulingModeCP1Fixed, schedulingModeCP1Additive} {
		if !saturationBreakApplies(mode) {
			t.Fatalf("%s should allow the saturation break", mode)
		}
	}
}

// The formal modes keep their policy mapping and get no S2 configuration.
func TestFormalModesUnchangedByS2Modes(t *testing.T) {
	formal := map[string]scheduler.Policy{
		schedulingModePerformanceOnly:    scheduler.PolicyPerformanceOnly,
		schedulingModeVerificationOnly:   scheduler.PolicyVerificationOnly,
		schedulingModeVerificationFixed:  scheduler.PolicyVerificationDrivenFixed,
		schedulingModeVerificationDriven: scheduler.PolicyVerificationDrivenFixed,
		schedulingModeDualTrustAdaptive:  scheduler.PolicyDualTrustAdaptive,
		schedulingModeDualTrustRepeat3:   scheduler.PolicyDualTrustRepeat3,
		schedulingModeBaselineShared:     scheduler.PolicyPerformanceOnly,
	}
	for mode, policy := range formal {
		if got := schedulerPolicyForMode(mode); got != policy {
			t.Errorf("%s -> %s, want %s", mode, got, policy)
		}
		cfg := scheduler.DefaultConfig()
		before := cfg.Digest()
		if err := applyS2ModeConfig(&cfg, mode); err != nil || cfg.Digest() != before {
			t.Errorf("%s: S2 mode config changed a formal configuration (err=%v)", mode, err)
		}
		if isS2Mode(mode) || isS2RoundRobinMode(mode) || !saturationBreakApplies(mode) {
			t.Errorf("%s classified as an S2 mode", mode)
		}
	}
}

func TestS2ModesConfigureTheScheduler(t *testing.T) {
	cases := []struct {
		mode   string
		policy scheduler.Policy
		check  func(scheduler.Config) bool
	}{
		{schedulingModeStaticRoundRobin, scheduler.PolicyVerificationOnly, func(c scheduler.Config) bool { return !c.EnableQuarantine }},
		{schedulingModeGreedyRoundRobin, scheduler.PolicyVerificationOnly, func(c scheduler.Config) bool { return !c.EnableQuarantine }},
		{schedulingModeCP1Fixed, scheduler.PolicyVerificationDrivenFixed, func(c scheduler.Config) bool {
			return c.ReliabilityModel == scheduler.ReliabilityModelCP1Fixed && c.QuarantineMode == "fixed" && c.EnableQuarantine
		}},
		{schedulingModeCP1Additive, scheduler.PolicyDualTrustAdaptive, func(c scheduler.Config) bool {
			return c.ScoreFormula == scheduler.ScoreFormulaCP1Additive && c.QuarantineMode == "adaptive"
		}},
	}
	for _, tc := range cases {
		cfg := scheduler.DefaultConfig()
		if err := applyS2ModeConfig(&cfg, tc.mode); err != nil {
			t.Fatalf("%s: %v", tc.mode, err)
		}
		if validateSchedulingMode(tc.mode) != nil || schedulerPolicyForMode(tc.mode) != tc.policy || !tc.check(cfg) || cfg.PolicyVersion != "s2-"+tc.mode+"-v1" {
			t.Errorf("%s: policy=%s config=%+v", tc.mode, schedulerPolicyForMode(tc.mode), cfg)
		}
	}
}

func TestParseRoundRobinAgents(t *testing.T) {
	if _, err := parseRoundRobinAgents(""); err == nil {
		t.Fatal("empty Agent list accepted")
	}
	if _, err := parseRoundRobinAgents("a,b,a"); err == nil {
		t.Fatal("duplicate Agent accepted")
	}
}
