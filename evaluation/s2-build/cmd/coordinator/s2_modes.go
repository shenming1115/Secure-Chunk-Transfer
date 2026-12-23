package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/scheduler"
)

// S2 scheduling modes. All four are reachable only through their -mode names;
// the formal modes keep their code paths.
const (
	// static-round-robin: chunk k is fixed to agent (k mod n), its a-th retry to
	// agent ((k+a) mod n); each Agent works through its own share under the same
	// in-flight limit and waits only for itself. No performance, trust,
	// quarantine or deprioritisation (CP1 §1.7, §3.15.1).
	schedulingModeStaticRoundRobin = "static-round-robin"
	// greedy-round-robin (exploratory): rotate over the Agents, skipping any
	// that is unavailable or at its in-flight limit. Pull-like allocation
	// without trust.
	schedulingModeGreedyRoundRobin = "greedy-round-robin"
	// cp1-fixed: CP1 §3.8/§3.9.1 fixed-threshold baseline (scheduler
	// ReliabilityModelCP1Fixed).
	schedulingModeCP1Fixed = "cp1-fixed"
	// cp1-additive: dual-trust-adaptive with CP1 §3.8.1's additive score
	// (scheduler ScoreFormulaCP1Additive).
	schedulingModeCP1Additive = "cp1-additive"
)

func isS2RoundRobinMode(mode string) bool {
	return mode == schedulingModeStaticRoundRobin || mode == schedulingModeGreedyRoundRobin
}

func isS2Mode(mode string) bool {
	return isS2RoundRobinMode(mode) || mode == schedulingModeCP1Fixed || mode == schedulingModeCP1Additive
}

// s2PolicyForMode maps the S2 modes onto existing scheduler policies; ok is
// false for every other mode.
func s2PolicyForMode(mode string) (scheduler.Policy, bool) {
	switch mode {
	case schedulingModeStaticRoundRobin, schedulingModeGreedyRoundRobin:
		// Verification still rejects invalid chunks and records evidence;
		// the round-robin selection never reads it.
		return scheduler.PolicyVerificationOnly, true
	case schedulingModeCP1Fixed:
		return scheduler.PolicyVerificationDrivenFixed, true
	case schedulingModeCP1Additive:
		return scheduler.PolicyDualTrustAdaptive, true
	}
	return "", false
}

// applyS2ModeConfig sets the scheduler configuration an S2 mode requires and
// tags it with its own policy_version, so events and decision traces name the
// model. Formal modes are left untouched.
func applyS2ModeConfig(cfg *scheduler.Config, mode string) error {
	switch mode {
	case schedulingModeStaticRoundRobin, schedulingModeGreedyRoundRobin:
		cfg.EnableQuarantine = false
		cfg.PolicyVersion = "s2-" + mode + "-v1"
	case schedulingModeCP1Fixed:
		scheduler.ConfigureCP1Fixed(cfg)
	case schedulingModeCP1Additive:
		scheduler.ConfigureCP1Additive(cfg)
	default:
		return nil
	}
	return cfg.Validate()
}

// roundRobinPlan is the fixed Agent order for the round-robin modes, given
// explicitly with -round-robin-agents so the partition never depends on
// which heartbeat arrived first.
type roundRobinPlan struct {
	agents []string
	next   int // greedy-round-robin: rotation position
}

func parseRoundRobinAgents(list string) (*roundRobinPlan, error) {
	seen := map[string]bool{}
	var agents []string
	for _, id := range strings.Split(list, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate Agent %q in -round-robin-agents", id)
		}
		seen[id] = true
		agents = append(agents, id)
	}
	if len(agents) == 0 {
		return nil, fmt.Errorf("round-robin modes require -round-robin-agents")
	}
	return &roundRobinPlan{agents: agents}, nil
}

// roundRobinCanTake is the scheduler's own availability admission
// (scheduler.State.AvailabilityAdmits: the checks of the real selection path
// before any trust rule), so the round-robin modes wait for exactly the
// capacity the trust-based modes see (review A11).
func roundRobinCanTake(state *scheduler.State, agentID string, chunkIndex int, chunkSize int64, now time.Time, ttl time.Duration) bool {
	ok, _ := state.AvailabilityAdmits(agentID, chunkIndex, chunkSize, now, ttl)
	return ok
}

// selectRoundRobin returns the round-robin target for a due chunk, or no target
// (the chunk waits) when the Agent the rule names cannot take it now. It records
// a minimal decision trace for the Coordinator's assignment event.
func (p *roundRobinPlan) selectRoundRobin(state *scheduler.State, chunkIndex int, now time.Time, ttl time.Duration, mode string) (string, string, bool) {
	chunk := state.Chunks[chunkIndex]
	if chunk == nil {
		return "", "unknown_chunk", false
	}
	n := len(p.agents)
	target, reason := "", ""
	switch mode {
	case schedulingModeStaticRoundRobin:
		// chunk.Attempt counts publications so far, so it is the retry number a.
		candidate := p.agents[(chunkIndex+chunk.Attempt)%n]
		if roundRobinCanTake(state, candidate, chunkIndex, chunk.ExpectedSize, now, ttl) {
			target, reason = candidate, "static_partition"
		} else {
			reason = "static_partition_agent_busy"
		}
	case schedulingModeGreedyRoundRobin:
		for step := 0; step < n; step++ {
			i := (p.next + step) % n
			if roundRobinCanTake(state, p.agents[i], chunkIndex, chunk.ExpectedSize, now, ttl) {
				target, reason = p.agents[i], "greedy_rotation"
				p.next = (i + 1) % n
				break
			}
		}
		if target == "" {
			reason = "greedy_rotation_all_busy"
		}
	}
	state.LastDecisionTrace = scheduler.CausalDecisionTrace{SelectionCriterion: mode, PolicyVersion: state.Config.PolicyVersion, ConfigDigest: state.Config.Digest(), Timestamp: now.UTC(), ChunkIndex: chunkIndex, ChunkSize: chunk.ExpectedSize, SelectedAgent: target, Reason: reason}
	return target, reason, target != ""
}

// activeRoundRobin is set by main for the round-robin modes; the Coordinator
// loop is single-threaded.
var activeRoundRobin *roundRobinPlan

// saturationBreakApplies limits -dispatch-saturation-break to modes whose
// selection goes through the scheduler and leaves a full candidate trace. The
// round-robin traces carry no candidates, and a static-partition wait says
// nothing about the other Agents' chunks.
func saturationBreakApplies(mode string) bool {
	return !isS2RoundRobinMode(mode)
}
