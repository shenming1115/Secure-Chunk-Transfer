package qos

import (
	"errors"
	"math"
	"time"
)

// NetworkConfig describes feedback timing and hysteresis, not security policy.
// Durations are serialized as nanoseconds in the authenticated checkpoint.
type NetworkConfig struct {
	Interval        time.Duration `json:"interval_ns"`
	Cooldown        time.Duration `json:"cooldown_ns"`
	IdleAfter       time.Duration `json:"idle_after_ns"`
	WarmupSamples   int           `json:"warmup_samples"`
	IncreaseAfter   int           `json:"increase_after"`
	DecreaseAfter   int           `json:"decrease_after"`
	Alpha           float64       `json:"alpha"`
	LatencyRatio    float64       `json:"latency_ratio"`
	ThroughputRatio float64       `json:"throughput_ratio"`
	LossHigh        float64       `json:"loss_high"`
	LossLow         float64       `json:"loss_low"`
}

func normalizeNetworkConfig(v NetworkConfig) (NetworkConfig, error) {
	if v.Interval == 0 {
		v.Interval = 500 * time.Millisecond
	}
	if v.Cooldown == 0 {
		v.Cooldown = time.Second
	}
	if v.IdleAfter == 0 {
		v.IdleAfter = 30 * time.Second
	}
	if v.WarmupSamples == 0 {
		v.WarmupSamples = 4
	}
	if v.IncreaseAfter == 0 {
		v.IncreaseAfter = 3
	}
	if v.DecreaseAfter == 0 {
		v.DecreaseAfter = 2
	}
	if v.Alpha == 0 {
		v.Alpha = .3
	}
	if v.LatencyRatio == 0 {
		v.LatencyRatio = 1.5
	}
	if v.ThroughputRatio == 0 {
		v.ThroughputRatio = .75
	}
	if v.LossHigh == 0 {
		v.LossHigh = .2
	}
	if v.LossLow == 0 {
		v.LossLow = .02
	}
	for _, x := range []float64{v.Alpha, v.LatencyRatio, v.ThroughputRatio, v.LossHigh, v.LossLow} {
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return v, errors.New("network feedback values must be finite")
		}
	}
	if v.Interval < 0 || v.Cooldown < v.Interval || v.IdleAfter <= v.Cooldown || v.WarmupSamples < 1 || v.IncreaseAfter < 1 || v.DecreaseAfter < 1 || v.Alpha <= 0 || v.Alpha > 1 || v.LatencyRatio <= 1 || v.ThroughputRatio <= 0 || v.ThroughputRatio >= 1 || v.LossLow < 0 || v.LossHigh > 1 || v.LossLow >= v.LossHigh {
		return v, errors.New("invalid network feedback interval, cooldown, warmup or hysteresis")
	}
	return v, nil
}

type FailureKind string

const (
	FailureTransport   FailureKind = "transport"
	FailureStorage     FailureKind = "storage"
	FailureSecurity    FailureKind = "security"
	FailureCancelled   FailureKind = "cancelled"
	FailureUnavailable FailureKind = "unavailable"
)

// AgentConfig is supplied only after heartbeat authentication and the existing
// scheduler's eligibility/capacity checks. This controller cannot make an
// ineligible Agent eligible or raise the authenticated/user capacity ceiling.
type AgentConfig struct {
	ID            string        `json:"id"`
	Capacity      int           `json:"capacity"`
	Authenticated bool          `json:"authenticated"`
	Eligible      bool          `json:"eligible"`
	LastSeen      time.Time     `json:"last_seen"`
	HeartbeatTTL  time.Duration `json:"heartbeat_ttl_ns"`
}

type NetworkMeasurement struct {
	// Representation bytes include encryption/erasure encoding overhead, once
	// per actual verified chunk delivery. They are not logical file goodput.
	VerifiedBytes   int64   `json:"verified_representation_bytes"`
	VerifiedSamples uint64  `json:"verified_samples"`
	TransportLosses uint64  `json:"operational_losses"`
	ExcludedSamples uint64  `json:"excluded_samples"`
	FreshSamples    int     `json:"fresh_verified_samples"`
	LatencyMS       float64 `json:"ewma_verified_operation_latency_ms"`
	BytesPerSecond  float64 `json:"ewma_verified_representation_bytes_per_second"`
	LossRate        float64 `json:"ewma_operational_loss_rate"`
	RateWindowMS    float64 `json:"representation_rate_window_ms"`
}

type NetworkDecision struct {
	Sequence                uint64             `json:"sequence"`
	At                      time.Time          `json:"at"`
	Scope                   string             `json:"scope"`
	AgentID                 string             `json:"agent_id,omitempty"`
	Previous                int                `json:"previous_window"`
	Window                  int                `json:"window"`
	Minimum                 int                `json:"minimum"`
	Maximum                 int                `json:"maximum"`
	Reason                  string             `json:"reason"`
	Measurement             NetworkMeasurement `json:"measured"`
	ReferenceLatencyMS      float64            `json:"healthy_reference_operation_latency_ms"`
	ReferenceBytesPerSecond float64            `json:"healthy_reference_representation_bytes_per_second"`
}

type NetworkWindowSnapshot struct {
	Window                  int                `json:"window"`
	Minimum                 int                `json:"minimum"`
	Maximum                 int                `json:"maximum"`
	InFlight                int                `json:"in_flight"`
	Warmup                  bool               `json:"warmup"`
	Eligible                bool               `json:"eligible"`
	LastObserved            time.Time          `json:"last_observed"`
	LastChanged             time.Time          `json:"last_changed"`
	Reason                  string             `json:"reason"`
	Measured                NetworkMeasurement `json:"measured"`
	ReferenceLatencyMS      float64            `json:"healthy_reference_operation_latency_ms"`
	ReferenceBytesPerSecond float64            `json:"healthy_reference_representation_bytes_per_second"`
}

type NetworkSnapshot struct {
	Config                           NetworkConfig                    `json:"config"`
	Paused                           bool                             `json:"paused"`
	Global                           NetworkWindowSnapshot            `json:"global"`
	Agents                           map[string]NetworkWindowSnapshot `json:"agents"`
	Decisions                        []NetworkDecision                `json:"decisions"`
	ExpectedSenderRateBytesPerSecond int64                            `json:"configured_sender_rate_target_bytes_per_second"`
}

type networkEpoch struct {
	started          time.Time
	bytes            int64
	duration         time.Duration
	verified, losses int
	demand           bool
}

type networkWindow struct {
	window, minimum, maximum, inFlight int
	measured                           NetworkMeasurement
	lastObserved, lastChanged          time.Time
	baselineLatency, baselineRate      float64
	good, bad                          int
	reason                             string
	epoch                              networkEpoch
	initialized                        bool
	rateStarted                        time.Time
	rateSamples                        []rateObservation
}

type rateObservation struct {
	at    time.Time
	bytes int64
}

type networkAgent struct {
	config AgentConfig
	networkWindow
}
type networkController struct {
	global    networkWindow
	agents    map[string]*networkAgent
	paused    bool
	sequence  uint64
	decisions []NetworkDecision
}

func newNetworkController(cfg Config) *networkController {
	return &networkController{global: networkWindow{window: cfg.MinInFlight, minimum: cfg.MinInFlight, maximum: cfg.MaxInFlight, reason: "warmup"}, agents: map[string]*networkAgent{}}
}

// Complete ties feedback to a live, unmodified permit. Repeated results cannot
// grant recovery credit. Bytes come from admission, never an Agent's claim.
func (c *Controller) Complete(permit Permit, sample Sample) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	stored, ok := c.permits[permit.ID]
	if !ok || stored != permit {
		return false
	}
	bound := c.permitMeta[permit.ID].agentID
	if sample.AgentID != "" && bound != "" && sample.AgentID != bound {
		return false
	}
	if bound != "" {
		sample.AgentID = bound
	}
	sample.Bytes = permit.Bytes
	c.releaseLocked(permit)
	c.observeLocked(sample)
	return true
}

// UpdateAgent accepts no untrusted capacity. Eligibility is refreshed by the
// owner whenever authenticated identity, scheduler state or capacity changes.
func (c *Controller) UpdateAgent(cfg AgentConfig, now time.Time) error {
	if cfg.ID == "" || len(cfg.ID) > 128 || cfg.Capacity < 0 || cfg.HeartbeatTTL <= 0 {
		return errors.New("invalid network Agent capacity or freshness")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network == nil {
		return nil
	}
	a := c.network.agents[cfg.ID]
	if a == nil {
		// Do not retain entries sourced from unauthenticated heartbeat traffic.
		if !cfg.Authenticated {
			return nil
		}
		a = &networkAgent{networkWindow: networkWindow{window: 1, minimum: 1, maximum: cfg.Capacity, reason: "warmup"}}
		c.network.agents[cfg.ID] = a
	}
	wasEligible := agentFresh(a.config, now)
	a.config = cfg
	a.maximum = cfg.Capacity
	a.minimum = min(1, cfg.Capacity)
	if a.window > a.maximum {
		old := a.window
		a.window = a.maximum
		c.recordNetworkDecision(&a.networkWindow, cfg.ID, old, "authenticated_capacity_bound", now)
	}
	if agentFresh(cfg, now) && !wasEligible {
		c.resetNetworkFresh(&a.networkWindow, cfg.ID, "agent_rejoin_warmup", now)
	}
	return nil
}

func agentFresh(a AgentConfig, now time.Time) bool {
	return a.Authenticated && a.Eligible && a.Capacity > 0 && !a.LastSeen.IsZero() && !a.LastSeen.After(now.Add(time.Second)) && now.Sub(a.LastSeen) <= a.HeartbeatTTL
}

// AgentAdmission only narrows the existing scheduler's eligible candidates.
func (c *Controller) AgentAdmission(id string, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network == nil {
		return ""
	}
	a := c.network.agents[id]
	if c.network.paused || a == nil || !agentFresh(a.config, now) {
		return "adaptive_unavailable"
	}
	c.checkNetworkIdle(&a.networkWindow, id, now)
	if a.inFlight >= a.window {
		a.epoch.demand = true
		return "adaptive_window"
	}
	return ""
}

func (c *Controller) BindAgent(p Permit, id string, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	stored, ok := c.permits[p.ID]
	if !ok || stored != p {
		return errors.New("network binding requires a live permit")
	}
	meta := c.permitMeta[p.ID]
	if meta.agentID != "" {
		if meta.agentID == id {
			return nil
		}
		return errors.New("permit already bound to another Agent")
	}
	if c.network != nil {
		a := c.network.agents[id]
		if c.network.paused || a == nil || !agentFresh(a.config, now) {
			return errors.New("adaptive_unavailable")
		}
		if a.inFlight >= a.window {
			a.epoch.demand = true
			return errors.New("adaptive_window")
		}
		a.inFlight++
	}
	meta.agentID = id
	c.permitMeta[p.ID] = meta
	return nil
}

func (c *Controller) releaseAgentLocked(id string) {
	if c.network != nil {
		if a := c.network.agents[id]; a != nil && a.inFlight > 0 {
			a.inFlight--
		}
	}
}

func (c *Controller) SetPaused(paused bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network == nil || c.network.paused == paused {
		return
	}
	c.network.paused = paused
	reason := "pause_drain"
	if !paused {
		reason = "resume_warmup"
	}
	c.resetNetworkFresh(&c.network.global, "", reason, now)
	for id, a := range c.network.agents {
		c.resetNetworkFresh(&a.networkWindow, id, reason, now)
	}
	c.window = c.network.global.window
}

// AdmissionReason explains concurrency admission. Payload pacing occurs at
// Reader, so an unused byte token is never described as a dispatch denial.
func (c *Controller) AdmissionReason(id string, bytes int64, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.tasks[id]
	if t == nil || bytes <= 0 {
		return "unknown"
	}
	if c.network != nil && c.network.paused {
		return "paused"
	}
	if len(c.permits) >= c.window {
		return "global_window"
	}
	if t.config.MaxInFlight > 0 && t.inFlight >= t.config.MaxInFlight {
		return "task_window"
	}
	return ""
}

func (c *Controller) observeNetworkLocked(s Sample) {
	now := s.ObservedAt
	if now.IsZero() {
		now = time.Now()
	}
	valid := s.Verified && !s.Failed && s.Failure == "" && s.Bytes > 0 && s.Duration > 0
	loss := s.Failed && s.Failure == FailureTransport
	if c.network.paused {
		valid, loss = false, false
	}
	if !valid && !loss {
		c.network.global.measured.ExcludedSamples++
		if a := c.network.agents[s.AgentID]; a != nil {
			a.measured.ExcludedSamples++
		}
		return
	}
	// A disconnected or isolated Agent is not a congestion observation. Global
	// feedback follows the same freshness rule when the sample has an Agent.
	if s.AgentID != "" {
		a := c.network.agents[s.AgentID]
		if a == nil || !agentFresh(a.config, now) {
			c.network.global.measured.ExcludedSamples++
			return
		}
		c.observeNetworkWindow(&a.networkWindow, s.AgentID, s, valid, now, 0)
	}
	c.observeNetworkWindow(&c.network.global, "", s, valid, now, c.config.RateBytesPerSecond)
	c.window = c.network.global.window
	c.latencyMS = c.network.global.measured.LatencyMS
	c.throughput = c.network.global.measured.BytesPerSecond
}

func (c *Controller) checkNetworkIdle(w *networkWindow, id string, now time.Time) {
	if !w.lastObserved.IsZero() && now.Sub(w.lastObserved) > c.config.Network.IdleAfter {
		c.resetNetworkFresh(w, id, "idle_warmup", now)
	}
}

func (c *Controller) resetNetworkFresh(w *networkWindow, id, reason string, now time.Time) {
	old := w.window
	w.window = min(w.maximum, w.minimum)
	w.measured.FreshSamples = 0
	w.good, w.bad = 0, 0
	w.epoch = networkEpoch{}
	w.baselineLatency, w.baselineRate = 0, 0
	w.initialized = false
	w.rateStarted = time.Time{}
	w.rateSamples = nil
	w.lastObserved = time.Time{}
	w.lastChanged = now
	c.recordNetworkDecision(w, id, old, reason, now)
}

func (c *Controller) observeNetworkWindow(w *networkWindow, id string, s Sample, valid bool, now time.Time, rateCap int64) {
	if !w.lastObserved.IsZero() && now.Before(w.lastObserved) {
		w.measured.ExcludedSamples++
		return
	}
	c.checkNetworkIdle(w, id, now)
	w.lastObserved = now
	if w.epoch.started.IsZero() {
		w.epoch.started = now
		if valid {
			w.epoch.started = now.Add(-s.Duration)
		}
	}
	if valid {
		w.measured.VerifiedBytes += s.Bytes
		w.measured.VerifiedSamples++
		w.measured.FreshSamples++
		w.epoch.bytes += s.Bytes
		w.epoch.duration += s.Duration
		w.epoch.verified++
		if w.rateStarted.IsZero() {
			w.rateStarted = now.Add(-s.Duration)
		}
		w.rateSamples = append(w.rateSamples, rateObservation{at: now, bytes: s.Bytes})
	} else {
		w.measured.TransportLosses++
		w.epoch.losses++
	}
	elapsed := now.Sub(w.epoch.started)
	if elapsed < c.config.Network.Interval {
		return
	}
	e := w.epoch
	w.epoch = networkEpoch{started: now}
	alpha := c.config.Network.Alpha
	loss := float64(e.losses) / float64(e.verified+e.losses)
	if !w.initialized {
		w.measured.LossRate = loss
	} else {
		w.measured.LossRate = alpha*loss + (1-alpha)*w.measured.LossRate
	}
	if e.verified > 0 {
		latency := float64(e.duration) / float64(e.verified) / float64(time.Millisecond)
		if !w.initialized {
			w.measured.LatencyMS = latency
		} else {
			w.measured.LatencyMS = alpha*latency + (1-alpha)*w.measured.LatencyMS
		}
	}
	rate, span := c.verifiedCompletionRate(w, now)
	if !w.initialized {
		w.measured.BytesPerSecond = rate
	} else {
		w.measured.BytesPerSecond = alpha*rate + (1-alpha)*w.measured.BytesPerSecond
	}
	w.measured.RateWindowMS = span.Seconds() * 1000
	w.initialized = true
	old := w.window
	reason := "stable"
	bad := w.measured.LossRate >= c.config.Network.LossHigh
	if w.baselineLatency > 0 && w.baselineRate > 0 && w.measured.LatencyMS > w.baselineLatency*c.config.Network.LatencyRatio && w.measured.BytesPerSecond < w.baselineRate*c.config.Network.ThroughputRatio {
		bad = true
		reason = "latency_throughput_degradation"
	}
	switch {
	case w.measured.FreshSamples < c.config.Network.WarmupSamples:
		reason = "warmup"
		w.good, w.bad = 0, 0
	case bad:
		w.bad++
		w.good = 0
		if reason == "stable" {
			reason = "operational_loss"
		}
		if w.bad >= c.config.Network.DecreaseAfter && now.Sub(w.lastChanged) >= c.config.Network.Cooldown {
			w.window = max(w.minimum, w.window/2)
			if w.window != old {
				w.lastChanged = now
			}
			w.bad = 0
		}
	case e.verified == 0 || w.measured.LossRate > c.config.Network.LossLow:
		reason = "recovery_hysteresis"
		w.good, w.bad = 0, 0
	case now.Sub(w.lastChanged) < c.config.Network.Cooldown:
		reason = "cooldown"
		w.good, w.bad = 0, 0
	case !e.demand:
		reason = "no_waiting_demand"
		w.good, w.bad = 0, 0
	case rateCap > 0 && w.measured.BytesPerSecond >= .90*float64(rateCap):
		reason = "configured_rate_target_satisfied"
		w.good, w.bad = 0, 0
	case w.window >= w.maximum:
		reason = "capacity_bound"
		w.good, w.bad = 0, 0
	default:
		w.good++
		w.bad = 0
		reason = "verified_stable_probe_pending"
		if w.good >= c.config.Network.IncreaseAfter {
			w.window++
			w.good = 0
			w.lastChanged = now
			reason = "verified_stable_probe"
		}
	}
	if w.baselineLatency == 0 && e.verified > 0 {
		w.baselineLatency, w.baselineRate = w.measured.LatencyMS, w.measured.BytesPerSecond
	} else if !bad && e.verified > 0 && w.measured.LossRate <= c.config.Network.LossLow {
		// Startup work and completion batching are not a permanent baseline.
		// Track the healthy reference slowly, then hold it during degradation.
		w.baselineLatency = min(w.baselineLatency, w.measured.LatencyMS)
		w.baselineRate = .2*w.measured.BytesPerSecond + .8*w.baselineRate
	}
	w.window = max(0, min(w.maximum, w.window))
	c.recordNetworkDecision(w, id, old, reason, now)
}

// The measured completion window covers at least four feedback intervals and
// twice the verified operation latency. Completion messages delivered in a
// burst therefore cannot masquerade as a suddenly faster payload path.
// History is bounded, and no unverified bytes enter this completion rate.
func (c *Controller) verifiedCompletionRate(w *networkWindow, now time.Time) (float64, time.Duration) {
	seconds := min(c.config.Network.IdleAfter.Seconds(), max(4*c.config.Network.Interval.Seconds(), 2*w.measured.LatencyMS/1000))
	var lookback time.Duration
	if seconds*float64(time.Second) >= float64(math.MaxInt64) {
		lookback = time.Duration(math.MaxInt64)
	} else {
		lookback = time.Duration(seconds * float64(time.Second))
	}
	start := now.Add(-lookback)
	if w.rateStarted.IsZero() {
		return 0, lookback
	}
	if start.Before(w.rateStarted) {
		start = w.rateStarted
	}
	first := 0
	for first < len(w.rateSamples) && w.rateSamples[first].at.Before(start) {
		first++
	}
	w.rateSamples = append([]rateObservation(nil), w.rateSamples[first:]...)
	if len(w.rateSamples) > 1024 {
		w.rateSamples = append([]rateObservation(nil), w.rateSamples[len(w.rateSamples)-1024:]...)
		start = maxTime(start, w.rateSamples[0].at.Add(-c.config.Network.Interval))
	}
	span := now.Sub(start)
	if span <= 0 {
		return 0, 0
	}
	bytes := 0.0
	for _, s := range w.rateSamples {
		bytes += float64(s.bytes)
	}
	return bytes / span.Seconds(), span
}

func maxTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

func (c *Controller) recordNetworkDecision(w *networkWindow, id string, old int, reason string, now time.Time) {
	w.reason = reason
	n := c.network
	n.sequence++
	scope := "global"
	if id != "" {
		scope = "agent"
	}
	n.decisions = append(n.decisions, NetworkDecision{Sequence: n.sequence, At: now.UTC(), Scope: scope, AgentID: id, Previous: old, Window: w.window, Minimum: w.minimum, Maximum: w.maximum, Reason: reason, Measurement: w.measured, ReferenceLatencyMS: w.baselineLatency, ReferenceBytesPerSecond: w.baselineRate})
	if len(n.decisions) > 64 {
		n.decisions = append([]NetworkDecision(nil), n.decisions[len(n.decisions)-64:]...)
	}
}

func (c *Controller) networkSnapshotLocked() NetworkSnapshot {
	n := c.network
	out := NetworkSnapshot{Config: c.config.Network, Paused: n.paused, Global: c.windowSnapshot(&n.global, len(c.permits), !n.paused), Agents: map[string]NetworkWindowSnapshot{}, Decisions: append([]NetworkDecision(nil), n.decisions...), ExpectedSenderRateBytesPerSecond: c.config.RateBytesPerSecond}
	for id, a := range n.agents {
		out.Agents[id] = c.windowSnapshot(&a.networkWindow, a.inFlight, agentFresh(a.config, time.Now()) && !n.paused)
	}
	return out
}

func (c *Controller) windowSnapshot(w *networkWindow, inFlight int, eligible bool) NetworkWindowSnapshot {
	return NetworkWindowSnapshot{Window: w.window, Minimum: w.minimum, Maximum: w.maximum, InFlight: inFlight, Warmup: w.measured.FreshSamples < c.config.Network.WarmupSamples, Eligible: eligible, LastObserved: w.lastObserved, LastChanged: w.lastChanged, Reason: w.reason, Measured: w.measured, ReferenceLatencyMS: w.baselineLatency, ReferenceBytesPerSecond: w.baselineRate}
}
