package scheduler

import (
	"errors"
	"time"
)

// S2 CP1-version scoring models. Both are reachable only through the new
// Config fields below, which are empty by default; with them empty every hook
// in scheduler.go is skipped and the four formal modes are unchanged.
const (
	// ScoreFormulaCP1Additive scores an eligible Agent exactly as CP1 §3.8.1:
	// I × (wS·S + wO·O + wP·P) with the configured weights and no further
	// factors (availability, forecast, probation and fairness multipliers are
	// dropped; availability and capacity act only through eligibility I).
	// Trust computation, the adaptive quarantine rule, shared-network awareness
	// and probation admission are the Dual-Trust ones. This compares CP1's
	// proposed score with the formal build's score as wholes, not a
	// single-factor ablation.
	ScoreFormulaCP1Additive = "cp1-additive"
	// ReliabilityModelCP1Fixed is CP1 §3.8/§3.9.1's fixed-threshold baseline: a
	// single reliability score R with fixed penalties, priority P×R×A, and three
	// states: healthy, reduced priority (deprioritized, R < 0.50) and
	// temporarily quarantined (R < 0.30). The mode disables exploration,
	// probation and shared-network cooldown, which CP1's baseline does not
	// define. P starts at the scheduler's prior 0.5 (throughput and latency
	// terms 0.5 each until verified samples exist).
	ReliabilityModelCP1Fixed = "cp1-fixed"

	// Thresholds and penalties in hundredths, so R is exact: in float64,
	// 1 - 7*0.10 is 0.29999999999999993 and would quarantine at R = 0.30.
	cp1DeprioritizeBelow = 50
	cp1QuarantineBelow   = 30
)

// CP1 §3.9.1 penalties, applied to the evidence counters the scheduler already
// keeps. Receiver reasons map to counters in classifyRejection: hash_mismatch
// (including stale content) counts as HashMismatches; invalid_hmac and wrong
// index/offset/size/file_version as MetadataMismatches; replay_nonce as
// ReplayMismatches; receipts the Coordinator rejects (forged completion,
// replay, unknown_session) as InvalidReceipts; late results as Stale; lease
// timeouts as Timeout. A dropped task is only visible as a lease timeout, so
// CP1's dropped-task penalty (-0.20) never applies.
const (
	cp1PenaltyTimeout        = 10
	cp1PenaltyStale          = 15
	cp1PenaltyInvalidReceipt = 35
	cp1PenaltyHashMismatch   = 40
)

// ConfigureCP1Fixed turns cfg into the cp1-fixed configuration: the CP1
// reliability model with fixed quarantine, and none of the mechanisms CP1's
// fixed baseline does not define (exploration, probation, shared-network
// cooldown, adaptive threshold).
func ConfigureCP1Fixed(cfg *Config) {
	cfg.ReliabilityModel = ReliabilityModelCP1Fixed
	cfg.QuarantineMode = "fixed"
	cfg.EnableQuarantine = true
	cfg.EnableAdaptiveThreshold = false
	cfg.EnableExploration = false
	cfg.EnableProbation = false
	cfg.EnableSharedNetwork = false
	cfg.PolicyVersion = "s2-cp1-fixed-v1"
}

// ConfigureCP1Additive turns cfg into the cp1-additive configuration: the
// Dual-Trust configuration with CP1's additive score.
func ConfigureCP1Additive(cfg *Config) {
	cfg.ScoreFormula = ScoreFormulaCP1Additive
	cfg.PolicyVersion = "s2-cp1-additive-v1"
}

func validateS2Models(c Config) error {
	if c.ScoreFormula != "" && c.ScoreFormula != ScoreFormulaCP1Additive {
		return errors.New("score_formula must be empty or cp1-additive")
	}
	if c.ReliabilityModel != "" && c.ReliabilityModel != ReliabilityModelCP1Fixed {
		return errors.New("reliability_model must be empty or cp1-fixed")
	}
	if c.ScoreFormula != "" && c.ReliabilityModel != "" {
		return errors.New("score_formula and reliability_model are separate S2 modes")
	}
	if c.ReliabilityModel == ReliabilityModelCP1Fixed && c.QuarantineMode != "fixed" {
		return errors.New("reliability_model cp1-fixed requires quarantine_mode fixed")
	}
	return nil
}

// CP1Reliability is CP1's single reliability score: 1.0 minus the fixed
// penalties for every recorded failure, clamped to [0,1]. CP1 defines no
// recovery, so R never increases.
func CP1Reliability(stats *AgentStats) float64 {
	return float64(cp1ReliabilityHundredths(stats)) / 100
}

func cp1ReliabilityHundredths(stats *AgentStats) int {
	r := 100 -
		cp1PenaltyTimeout*stats.Timeout -
		cp1PenaltyStale*stats.Stale -
		cp1PenaltyInvalidReceipt*(stats.MetadataMismatches+stats.ReplayMismatches+stats.InvalidReceipts) -
		cp1PenaltyHashMismatch*stats.HashMismatches
	return max(0, min(100, r))
}

// cp1FixedScore is P×R×A for an eligible Agent (a quarantined Agent is never
// scored, which is CP1's A = 0). A is the load-based availability the scheduler
// already computes. An Agent below the deprioritisation threshold is ranked
// below every Agent at or above it.
func (s *State) cp1FixedScore(stats *AgentStats, performance float64) float64 {
	availability, _ := s.availabilityAndPrediction(stats)
	score := performance * CP1Reliability(stats) * availability
	if cp1ReliabilityHundredths(stats) < cp1DeprioritizeBelow {
		score -= 1
	}
	return score
}

// cp1AdditiveScore is CP1 §3.8.1's score for an eligible Agent (I = 1):
// wS·S + wO·O + wP·P. ReliabilityWeight is the configured weight of S and
// AvailabilityWeight that of O, as in the geometric formula.
func (s *State) cp1AdditiveScore(performance, security, operational float64) float64 {
	return s.Config.ReliabilityWeight*security + s.Config.AvailabilityWeight*operational + s.Config.PerformanceWeight*performance
}

// cp1FixedQuarantineIfRequired quarantines once R falls below 0.30, on any
// recorded failure (CP1: "quarantined below 0.30"). Two security failures
// already reach it, so CP1's "or after repeated security failures" needs no
// separate rule. The duration and the following probation are the existing
// fixed mode's (CP1 does not define them).
func (s *State) cp1FixedQuarantineIfRequired(stats *AgentStats, now time.Time) {
	if stats.Quarantined || cp1ReliabilityHundredths(stats) >= cp1QuarantineBelow {
		return
	}
	s.quarantine(stats, "cp1_reliability_below_0.30", "", now)
}

// cp1FixedApplyState replaces the Dual-Trust state rules (security or
// operational trust below their thresholds) with CP1's: reduced priority below
// R 0.50, healthy otherwise. Quarantine is set by cp1FixedQuarantineIfRequired.
func (s *State) cp1FixedApplyState(stats *AgentStats, reason, evidenceID string, now time.Time) {
	if stats.Quarantined || stats.AgentState == AgentQuarantined {
		return
	}
	if cp1ReliabilityHundredths(stats) < cp1DeprioritizeBelow {
		s.transition(stats, AgentDeprioritized, "cp1_reliability_below_0.50", evidenceID, now)
		return
	}
	s.transition(stats, AgentHealthy, reason, evidenceID, now)
}

// cp1FixedRequarantine re-evaluates an Agent whose quarantine cooldown has
// elapsed: CP1 defines no recovery of R, so an Agent quarantined below 0.30 is
// still below it and is quarantined again for another cooldown (in effect for
// the rest of the session). Reports whether it was re-quarantined.
func (s *State) cp1FixedRequarantine(stats *AgentStats, now time.Time) bool {
	if !stats.Quarantined || stats.QuarantinedUntil.IsZero() || now.Before(stats.QuarantinedUntil) || cp1ReliabilityHundredths(stats) >= cp1QuarantineBelow {
		return false
	}
	s.quarantine(stats, "cp1_reliability_still_below_0.30_after_cooldown", "", now)
	return true
}

func (s *State) cp1Fixed() bool {
	return s.Config.ReliabilityModel == ReliabilityModelCP1Fixed
}
