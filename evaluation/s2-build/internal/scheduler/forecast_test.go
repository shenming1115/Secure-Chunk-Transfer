package scheduler

import (
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestPredictionDeprioritizesGradualDegradationAndRecovers(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PredictionMinimumObservations = 3
	cfg.PredictionWeight = .8
	state := NewStateWithConfig(1, 3, time.Second, cfg)
	if err := state.SetPolicy(PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	good := state.agentStats("good")
	degrading := state.agentStats("degrading")
	for _, stats := range []*AgentStats{good, degrading} {
		stats.Registered = true
		stats.LastSeen = now
		stats.Capacity = 2
		stats.AvailableSlots = 2
		stats.SecurityTrust = 1
		stats.OperationalReliability = 1
	}
	for i := 0; i < 6; i++ {
		state.updateOutcomeForecast(good, 100, false, false, false, true, now.Add(time.Duration(i)*time.Second))
		state.updateOutcomeForecast(degrading, int64(100+i*400), i > 1, i > 2, i > 2, i <= 2, now.Add(time.Duration(i)*time.Second))
	}
	if degrading.PredictedOperationalReliability >= good.PredictedOperationalReliability {
		t.Fatalf("degradation not forecast: good=%v bad=%v", good.PredictedOperationalReliability, degrading.PredictedOperationalReliability)
	}
	selected, _, ok := state.SelectAgent(0, now, time.Minute)
	if !ok || selected != "good" {
		t.Fatalf("degrading Agent selected: %s", selected)
	}
	before := degrading.PredictedOperationalReliability
	for i := 0; i < 12; i++ {
		state.updateOutcomeForecast(degrading, 90, false, false, false, true, now.Add(time.Duration(10+i)*time.Second))
	}
	if degrading.PredictedOperationalReliability <= before || degrading.PredictedOperationalReliability < .75 {
		t.Fatalf("recovery failed: before=%v after=%v", before, degrading.PredictedOperationalReliability)
	}
}

func TestPredictionWarmupFairnessHighCapacityTimeoutAndQuarantineBoundary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PredictionMinimumObservations = 4
	cfg.PredictionWeight = .9
	state := NewStateWithConfig(1, 3, time.Second, cfg)
	if err := state.SetPolicy(PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	newAgent := state.agentStats("new")
	newAgent.Registered = true
	newAgent.LastSeen = now
	newAgent.Capacity = 2
	newAgent.AvailableSlots = 2
	state.recomputeForecast(newAgent, now)
	if newAgent.PredictedOperationalReliability != 1 || newAgent.ForecastReasonCodes[0] != "prediction_warmup" {
		t.Fatal("new Agent warmup is not neutral")
	}
	high := state.agentStats("high-timeout")
	high.Registered = true
	high.LastSeen = now
	high.Capacity = cfg.MaxInFlightPerAgent
	high.AvailableSlots = high.Capacity
	for i := 0; i < 8; i++ {
		state.updateOutcomeForecast(high, 0, i > 0, true, true, false, now)
	}
	healthy := state.agentStats("healthy")
	healthy.Registered = true
	healthy.LastSeen = now
	healthy.Capacity = 1
	healthy.AvailableSlots = 1
	for i := 0; i < 8; i++ {
		state.updateOutcomeForecast(healthy, 100, false, false, false, true, now)
	}
	selected, _, _ := state.SelectAgent(0, now, time.Minute)
	if selected == "high-timeout" {
		t.Fatal("high capacity overrode poor timeout forecast")
	}
	high.Quarantined = true
	high.AgentState = AgentQuarantined
	high.QuarantinedUntil = now.Add(time.Hour)
	high.PredictedOperationalReliability = 1
	if selected, _, _ := state.SelectAgent(0, now, time.Minute); selected == "high-timeout" {
		t.Fatal("forecast restored quarantined Agent")
	}
}

func TestEqualHealthyForecastsRemainFair(t *testing.T) {
	state := NewState(1)
	if err := state.SetPolicy(PolicyDualTrustAdaptive); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, id := range []string{"a", "b"} {
		state.RegisterHeartbeat(protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: id, Status: "ready", MaxConcurrency: 2, AvailableSlots: 2}, now)
		stats := state.Agents[id]
		for i := 0; i < 5; i++ {
			state.updateOutcomeForecast(stats, 100, false, false, false, true, now)
		}
	}
	a, b := state.Agents["a"], state.Agents["b"]
	for i := 0; i < 20; i++ {
		if state.agentScore(a) > state.agentScore(b) {
			a.Assigned++
		} else {
			b.Assigned++
		}
	}
	difference := a.Assigned - b.Assigned
	if difference < 0 {
		difference = -difference
	}
	if difference > 1 {
		t.Fatalf("fair distribution drifted: a=%d b=%d", a.Assigned, b.Assigned)
	}
}

func TestPredictionFactorDoesNotContaminateBaselinePolicies(t *testing.T) {
	state := NewState(1)
	stats := state.agentStats("degrading")
	stats.Capacity = 2
	stats.AvailableSlots = 2
	stats.ForecastObservations = state.Config.PredictionMinimumObservations
	stats.PredictedOperationalReliability = 0.05
	for _, policy := range []Policy{PolicyPerformanceOnly, PolicyVerificationOnly, PolicyVerificationDrivenFixed} {
		if err := state.SetPolicy(policy); err != nil {
			t.Fatal(err)
		}
		_, factor := state.availabilityAndPrediction(stats)
		if factor != 1 {
			t.Fatalf("policy %s received predictive factor %v", policy, factor)
		}
	}
}

func TestPredictionRecoveryCreditIsConfigurable(t *testing.T) {
	now := time.Now()
	makeStats := func(recovery float64) (*State, *AgentStats) {
		cfg := DefaultConfig()
		cfg.PredictionMinimumObservations = 1
		cfg.PredictionRecoveryPerSuccess = recovery
		state := NewStateWithConfig(1, 3, time.Second, cfg)
		stats := state.agentStats("agent")
		state.updateOutcomeForecast(stats, 1000, true, true, true, false, now)
		state.updateOutcomeForecast(stats, 100, false, false, false, true, now.Add(time.Second))
		return state, stats
	}
	_, withoutCredit := makeStats(0)
	_, withCredit := makeStats(.4)
	if withCredit.PredictedOperationalRisk >= withoutCredit.PredictedOperationalRisk {
		t.Fatalf("configured recovery credit had no effect: without=%v with=%v", withoutCredit.PredictedOperationalRisk, withCredit.PredictedOperationalRisk)
	}
}
