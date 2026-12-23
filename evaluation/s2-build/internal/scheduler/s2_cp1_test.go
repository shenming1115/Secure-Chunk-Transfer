package scheduler

import (
	"math"
	"testing"
	"time"
)

// The S2 fields are omitted from JSON when empty, so the configuration digest
// recorded in every formal decision trace is unchanged (value computed at
// 92bcc0d, before the fields existed).
func TestS2FieldsLeaveFormalConfigDigestUnchanged(t *testing.T) {
	const formalDigest = "c61cb29209b9625a1e5a79fbfae545d1207a4ebaf53a4646f1b385cde765efa7"
	example, err := LoadConfig("../../config/scheduler.example.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{"default": DefaultConfig(), "example": example} {
		if cfg.ScoreFormula != "" || cfg.ReliabilityModel != "" || cfg.Digest() != formalDigest {
			t.Fatalf("%s config changed: score_formula=%q reliability_model=%q digest=%s", name, cfg.ScoreFormula, cfg.ReliabilityModel, cfg.Digest())
		}
	}
}

// With the S2 fields empty, agentScore is exactly the formal expression for
// every formal policy (bit-for-bit, not approximately).
func TestS2FieldsEmptyKeepFormalAgentScore(t *testing.T) {
	now := time.Unix(100, 0)
	for _, policy := range []Policy{PolicyPerformanceOnly, PolicyVerificationOnly, PolicyVerificationDrivenFixed, PolicyDualTrustAdaptive} {
		state := NewStateWithConfig(4, 3, time.Second, DefaultConfig())
		if err := state.SetPolicy(policy); err != nil {
			t.Fatal(err)
		}
		for i, s := range []struct{ trust, op float64 }{{1, 1}, {0.4, 0.9}, {0.95, 0.3}, {0.005, 0.02}} {
			stats := state.agentStats("agent")
			stats.SecurityTrust, stats.OperationalReliability = s.trust, s.op
			stats.Assigned, stats.ActiveAssignments, stats.ProbationRemaining = i, i%2, i%2
			stats.Timeout, stats.HashMismatches = i, i
			got := state.agentScore(stats)
			want := formalAgentScore(state, stats)
			if got != want {
				t.Fatalf("%s case %d: score %v, formal expression %v", policy, i, got, want)
			}
		}
		_ = now
	}
}

// formalAgentScore is agentScore as frozen at 91402b2.
func formalAgentScore(s *State, stats *AgentStats) float64 {
	performance := s.performanceScore(stats)
	operational := math.Max(0.01, stats.OperationalReliability)
	security := math.Max(0.01, stats.SecurityTrust)
	if !s.Config.EnableOperationalTrust {
		operational = 1
	}
	if !s.Config.EnableSecurityTrust {
		security = 1
	}
	availability, forecastFactor := s.availabilityAndPrediction(stats)
	fairness := 1 / (1 + float64(stats.Assigned))
	probation := 1.0
	if stats.ProbationRemaining > 0 {
		probation = 0.5
	}
	switch s.Policy {
	case PolicyPerformanceOnly:
		return performance * availability * forecastFactor * math.Pow(fairness, s.Config.FairnessWeight)
	case PolicyVerificationOnly:
		return security * availability * probation * forecastFactor * math.Pow(fairness, s.Config.FairnessWeight)
	default:
		return math.Pow(performance, s.Config.PerformanceWeight) * math.Pow(security, s.Config.ReliabilityWeight) * math.Pow(operational, s.Config.AvailabilityWeight) * availability * forecastFactor * probation * math.Pow(fairness, s.Config.FairnessWeight)
	}
}

func TestCP1ReliabilityPenalties(t *testing.T) {
	cases := []struct {
		name  string
		stats AgentStats
		want  float64
	}{
		{"no evidence", AgentStats{}, 1},
		{"timeout -0.10", AgentStats{Timeout: 1}, 0.90},
		{"stale result -0.15", AgentStats{Stale: 1}, 0.85},
		{"metadata mismatch -0.35", AgentStats{MetadataMismatches: 1}, 0.65},
		{"replay -0.35", AgentStats{ReplayMismatches: 1}, 0.65},
		{"invalid receipt or forged completion -0.35", AgentStats{InvalidReceipts: 1}, 0.65},
		{"hash mismatch -0.40", AgentStats{HashMismatches: 1}, 0.60},
		{"CP1 table 3.3 evil agent after two hash mismatches", AgentStats{HashMismatches: 2}, 0.20},
		{"CP1 table 3.3 slow agent after repeated timeouts", AgentStats{Timeout: 3}, 0.70},
		{"clamped at zero", AgentStats{HashMismatches: 5}, 0},
		{"exactly 0.30 after seven timeouts", AgentStats{Timeout: 7}, 0.30},
	}
	for _, tc := range cases {
		if got := CP1Reliability(&tc.stats); math.Abs(got-tc.want) > 1e-12 {
			t.Errorf("%s: R=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func cp1FixedState(t *testing.T) *State {
	t.Helper()
	cfg := DefaultConfig()
	ConfigureCP1Fixed(&cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	state := NewStateWithConfig(16, 8, time.Second, cfg)
	if err := state.SetPolicy(PolicyVerificationDrivenFixed); err != nil {
		t.Fatal(err)
	}
	return state
}

// CP1 table 3.3: Priority Weight = P × R × A.
func TestCP1FixedScoreMatchesCP1Table(t *testing.T) {
	state := cp1FixedState(t)
	cases := []struct {
		name        string
		performance float64
		stats       AgentStats
		want        float64
	}{
		{"normal-agent", 0.85, AgentStats{}, 0.85},
		{"slow-agent after repeated timeouts", 0.45, AgentStats{Timeout: 3}, 0.315},
	}
	for _, tc := range cases {
		stats := tc.stats
		stats.Capacity, stats.AvailableSlots = 2, 2 // idle Agent: availability 1
		if got := state.cp1FixedScore(&stats, tc.performance); math.Abs(got-tc.want) > 1e-12 {
			t.Errorf("%s: priority %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCP1FixedDeprioritisesBelowHalf(t *testing.T) {
	state := cp1FixedState(t)
	fastButUnreliable := AgentStats{Capacity: 2, AvailableSlots: 2, HashMismatches: 1, Timeout: 2} // R = 0.40
	slowButReliable := AgentStats{Capacity: 2, AvailableSlots: 2}                                  // R = 1
	if state.cp1FixedScore(&fastButUnreliable, 1.0) >= state.cp1FixedScore(&slowButReliable, 0.05) {
		t.Fatal("an Agent below R 0.50 must rank below every Agent at or above it")
	}
}

func TestCP1FixedQuarantinesBelowPointThree(t *testing.T) {
	now := time.Unix(1000, 0)
	state := cp1FixedState(t)
	evil := state.agentStats("evil")
	evil.HashMismatches = 1
	state.quarantineIfRequired(evil, now)
	if evil.Quarantined {
		t.Fatal("quarantined after one hash mismatch (R=0.60)")
	}
	evil.HashMismatches = 2 // R = 0.20: CP1 table 3.3 evil agent
	state.quarantineIfRequired(evil, now)
	if !evil.Quarantined || evil.LastTransitionReason != "cp1_reliability_below_0.30" {
		t.Fatalf("two hash mismatches did not quarantine: %+v", evil)
	}

	// Lease timeouts alone also reach the threshold: CP1's single score does not
	// separate operational from security evidence (what Dual-Trust changes).
	slow := state.agentStats("slow")
	for i := 1; i <= 8; i++ {
		chunk := state.Chunks[i]
		chunk.AssignedAgent = "slow"
		chunk.Attempt = 1
		state.markTimeout(chunk, now.Add(time.Duration(i)*time.Second))
		if i < 8 && slow.Quarantined {
			t.Fatalf("quarantined after %d timeouts (R=%.2f)", i, CP1Reliability(slow))
		}
	}
	if !slow.Quarantined {
		t.Fatalf("eight timeouts (R=0.20) did not quarantine: R=%.2f", CP1Reliability(slow))
	}

	// Stale results count too.
	late := state.agentStats("late")
	late.Timeout = 3 // R 0.70
	for i := 0; i < 3; i++ {
		state.markStale(late, now)
	}
	if !late.Quarantined { // 0.70 - 3*0.15 = 0.25
		t.Fatalf("stale results did not quarantine: R=%.2f", CP1Reliability(late))
	}
}

func TestCP1AdditiveScoreIsExactlyCP1(t *testing.T) {
	cfg := DefaultConfig()
	ConfigureCP1Additive(&cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	state := NewStateWithConfig(4, 3, time.Second, cfg)
	if err := state.SetPolicy(PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	stats := state.agentStats("agent")
	stats.SecurityTrust, stats.OperationalReliability, stats.Assigned, stats.ActiveAssignments, stats.ProbationRemaining = 0.6, 0.8, 3, 1, 1
	stats.Capacity, stats.AvailableSlots = 2, 1
	performance := state.performanceScore(stats)
	want := 0.40*0.6 + 0.15*0.8 + 0.45*performance // I × (wS·S + wO·O + wP·P), nothing else
	if got := state.agentScore(stats); math.Abs(got-want) > 1e-12 {
		t.Fatalf("score %v, want %v (no availability, forecast, probation or fairness factor)", got, want)
	}
	// One component near zero no longer zeroes the score (CP1 §3.8.1's reason),
	// and S and O enter as they are: no 0.01 floor (review B2, exact check per G8).
	stats.SecurityTrust = 0
	want = 0.40*0 + 0.15*0.8 + 0.45*performance
	if got := state.agentScore(stats); math.Abs(got-want) > 1e-12 {
		t.Fatalf("score with S = 0 is %v, want exactly %v (a 0.01 floor would add %v)", got, want, 0.40*0.01)
	}
	stats.SecurityTrust, stats.OperationalReliability = 0.6, 0
	want = 0.40*0.6 + 0.15*0 + 0.45*performance
	if got := state.agentScore(stats); math.Abs(got-want) > 1e-12 {
		t.Fatalf("score with O = 0 is %v, want exactly %v (a 0.01 floor would add %v)", got, want, 0.15*0.01)
	}
	if state.Config.QuarantineMode != "adaptive" || !state.Config.EnableProbation || !state.Config.EnableSharedNetwork {
		t.Fatal("cp1-additive must keep the Dual-Trust quarantine, probation and shared-network mechanisms")
	}
}

func TestCP1FixedDisablesMechanismsCP1DoesNotDefine(t *testing.T) {
	cfg := cp1FixedState(t).Config
	if cfg.EnableExploration || cfg.EnableProbation || cfg.EnableSharedNetwork || cfg.EnableAdaptiveThreshold || cfg.QuarantineMode != "fixed" {
		t.Fatalf("cp1-fixed config = %+v", cfg)
	}
	// P starts at the scheduler prior: throughput and latency terms 0.5 each.
	if p := cp1FixedState(t).performanceScore(&AgentStats{}); p != 0.5 {
		t.Fatalf("performance prior = %v, want 0.5", p)
	}
}

// Over a run of failures an Agent visits only CP1's three states, and once
// quarantined it stays quarantined: after each cooldown R is still below 0.30.
func TestCP1FixedThreeStatesAndRequarantine(t *testing.T) {
	now := time.Unix(1000, 0)
	state := cp1FixedState(t)
	stats := state.agentStats("agent")
	stats.Registered = true
	step := func(apply func()) {
		now = now.Add(time.Second)
		apply()
		state.applyAgentState(stats, "test", "", now)
	}
	step(func() { stats.Timeout = 2 }) // R 0.80
	if stats.AgentState != AgentHealthy {
		t.Fatalf("R 0.80: state %s", stats.AgentState)
	}
	step(func() { stats.Timeout = 6 }) // R 0.40
	if stats.AgentState != AgentDeprioritized {
		t.Fatalf("R 0.40: state %s, want reduced priority", stats.AgentState)
	}
	step(func() { stats.HashMismatches = 1; state.quarantineIfRequired(stats, now) }) // R 0.00
	if !stats.Quarantined {
		t.Fatal("R 0.00 not quarantined")
	}
	for cooldown := 0; cooldown < 3; cooldown++ {
		now = stats.QuarantinedUntil.Add(time.Millisecond)
		state.refreshQuarantine(stats, now)
		if !stats.Quarantined || !stats.QuarantinedUntil.After(now) || stats.LastTransitionReason != "cp1_reliability_still_below_0.30_after_cooldown" {
			t.Fatalf("cooldown %d: released or not re-quarantined: %+v", cooldown, stats)
		}
	}
	for _, tr := range stats.Transitions {
		if tr.To != AgentHealthy && tr.To != AgentDeprioritized && tr.To != AgentQuarantined {
			t.Fatalf("state %s is not one of CP1's three", tr.To)
		}
	}
}

func TestS2ModelConfigValidation(t *testing.T) {
	bad := []Config{}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.ScoreFormula = "multiplicative" },
		func(c *Config) { c.ReliabilityModel = "cp2" },
		func(c *Config) {
			c.ScoreFormula, c.ReliabilityModel = ScoreFormulaCP1Additive, ReliabilityModelCP1Fixed
		},
		func(c *Config) { c.ReliabilityModel = ReliabilityModelCP1Fixed; c.QuarantineMode = "adaptive" },
	} {
		cfg := DefaultConfig()
		mutate(&cfg)
		bad = append(bad, cfg)
	}
	for i, cfg := range bad {
		if cfg.Validate() == nil {
			t.Errorf("invalid S2 model config %d accepted", i)
		}
	}
}
