package scheduler

import (
	"math"
	"sort"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

type ForecastSnapshot struct {
	Warmup                   bool     `json:"warmup"`
	Observations             int      `json:"observations"`
	MinimumObservations      int      `json:"minimum_observations"`
	PredictedReliability     float64  `json:"predicted_operational_reliability"`
	PredictedRisk            float64  `json:"predicted_operational_risk"`
	ValidCompletionRate      float64  `json:"ewma_valid_completion_rate"`
	TimeoutRate              float64  `json:"ewma_timeout_rate"`
	RetryRate                float64  `json:"ewma_retry_rate"`
	FailureRate              float64  `json:"ewma_failure_rate"`
	CapacitySaturation       float64  `json:"ewma_capacity_saturation"`
	LatencyTrend             float64  `json:"ewma_latency_degradation_trend"`
	AvailableSlotShrinkTrend float64  `json:"ewma_available_slot_shrink_trend"`
	ReasonCodes              []string `json:"reason_codes,omitempty"`
}

func ewma(previous, sample, alpha float64, initialized bool) float64 {
	if !initialized {
		return sample
	}
	return alpha*sample + (1-alpha)*previous
}

func (s *State) updateHeartbeatForecast(stats *AgentStats, heartbeat protocol.AgentHeartbeat, now time.Time) {
	if !s.Config.EnablePrediction {
		return
	}
	initialized := stats.ForecastHeartbeatObservations > 0
	capacity := effectiveCapacity(stats, s.Config)
	saturation := 1.0
	if capacity > 0 {
		saturation = clamp01(float64(maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments)) / float64(capacity))
	}
	shrink := 0.0
	if initialized && stats.PreviousAvailableSlots > 0 && stats.AvailableSlots < stats.PreviousAvailableSlots {
		shrink = clamp01(float64(stats.PreviousAvailableSlots-stats.AvailableSlots) / float64(maxInt(1, stats.PreviousAvailableSlots)))
	}
	stats.EWMACapacitySaturation = ewma(stats.EWMACapacitySaturation, saturation, s.Config.PredictionAlpha, initialized)
	stats.EWMASlotShrinkTrend = ewma(stats.EWMASlotShrinkTrend, shrink, s.Config.PredictionTrendAlpha, initialized)
	stats.PreviousAvailableSlots = stats.AvailableSlots
	stats.ForecastHeartbeatObservations++
	s.recomputeForecast(stats, now)
}

func (s *State) updateOutcomeForecast(stats *AgentStats, latencyMS int64, retry, timeout, failed, valid bool, now time.Time) {
	if !s.Config.EnablePrediction {
		return
	}
	initialized := stats.ForecastObservations > 0
	alpha := s.Config.PredictionAlpha
	stats.EWMAValidCompletionRate = ewma(stats.EWMAValidCompletionRate, boolFloat(valid), alpha, initialized)
	stats.EWMATimeoutRate = ewma(stats.EWMATimeoutRate, boolFloat(timeout), alpha, initialized)
	stats.EWMARetryRate = ewma(stats.EWMARetryRate, boolFloat(retry), alpha, initialized)
	stats.EWMAFailureRate = ewma(stats.EWMAFailureRate, boolFloat(failed), alpha, initialized)
	if latencyMS > 0 {
		latency := float64(latencyMS)
		trend := 0.0
		if stats.PreviousForecastLatencyMS > 0 && latency > stats.PreviousForecastLatencyMS {
			trend = clamp01((latency - stats.PreviousForecastLatencyMS) / s.Config.PredictionLatencyScaleMS)
		}
		stats.EWMALatencyTrend = ewma(stats.EWMALatencyTrend, trend, s.Config.PredictionTrendAlpha, stats.PreviousForecastLatencyMS > 0)
		stats.PreviousForecastLatencyMS = latency
	}
	stats.ForecastObservations++
	s.recomputeForecast(stats, now)
	if valid && stats.ForecastObservations >= s.Config.PredictionMinimumObservations && stats.PredictedOperationalRisk > 0 {
		stats.PredictedOperationalRisk = math.Max(0, stats.PredictedOperationalRisk-s.Config.PredictionRecoveryPerSuccess)
		stats.PredictedOperationalReliability = 1 - stats.PredictedOperationalRisk
		stats.ForecastReasonCodes = append(stats.ForecastReasonCodes, "verified_recovery_credit")
		sort.Strings(stats.ForecastReasonCodes)
	}
}

func (s *State) recomputeForecast(stats *AgentStats, now time.Time) {
	if stats.ForecastObservations < s.Config.PredictionMinimumObservations {
		stats.PredictedOperationalRisk = 0
		stats.PredictedOperationalReliability = 1
		stats.ForecastReasonCodes = []string{"prediction_warmup"}
		stats.LastForecastAt = now.UTC()
		return
	}
	risk := 0.25*stats.EWMATimeoutRate + 0.15*stats.EWMARetryRate + 0.20*(1-stats.EWMAValidCompletionRate) + 0.15*stats.EWMAFailureRate + 0.10*stats.EWMACapacitySaturation + 0.10*stats.EWMALatencyTrend + 0.05*stats.EWMASlotShrinkTrend
	risk = clamp01(risk)
	stats.PredictedOperationalRisk = risk
	stats.PredictedOperationalReliability = 1 - risk
	reasons := make([]string, 0, 6)
	if stats.EWMATimeoutRate >= .25 {
		reasons = append(reasons, "rising_timeout_rate")
	}
	if stats.EWMARetryRate >= .25 {
		reasons = append(reasons, "rising_retry_rate")
	}
	if stats.EWMAFailureRate >= .25 {
		reasons = append(reasons, "recent_failure_trend")
	}
	if stats.EWMALatencyTrend >= .20 {
		reasons = append(reasons, "rising_verified_latency")
	}
	if stats.EWMACapacitySaturation >= .75 {
		reasons = append(reasons, "capacity_saturation")
	}
	if stats.EWMASlotShrinkTrend >= .20 {
		reasons = append(reasons, "shrinking_available_slots")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "forecast_stable")
	}
	sort.Strings(reasons)
	stats.ForecastReasonCodes = reasons
	stats.LastForecastAt = now.UTC()
}

func (s *State) forecastSnapshot(stats *AgentStats) ForecastSnapshot {
	if stats == nil {
		return ForecastSnapshot{}
	}
	return ForecastSnapshot{Warmup: stats.ForecastObservations < s.Config.PredictionMinimumObservations, Observations: stats.ForecastObservations, MinimumObservations: s.Config.PredictionMinimumObservations,
		PredictedReliability: stats.PredictedOperationalReliability, PredictedRisk: stats.PredictedOperationalRisk, ValidCompletionRate: stats.EWMAValidCompletionRate,
		TimeoutRate: stats.EWMATimeoutRate, RetryRate: stats.EWMARetryRate, FailureRate: stats.EWMAFailureRate, CapacitySaturation: stats.EWMACapacitySaturation,
		LatencyTrend: stats.EWMALatencyTrend, AvailableSlotShrinkTrend: stats.EWMASlotShrinkTrend, ReasonCodes: append([]string(nil), stats.ForecastReasonCodes...)}
}

func boolFloat(value bool) float64 {
	if value {
		return 1
	}
	return 0
}
