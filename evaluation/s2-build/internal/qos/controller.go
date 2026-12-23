// Package qos provides process-wide resource admission and payload rate limits.
// Admission is independent of cryptographic verification and Agent eligibility.
package qos

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

type Priority string

const (
	PriorityBackground Priority = "background"
	PriorityNormal     Priority = "normal"
	PriorityUrgent     Priority = "urgent"
)

type Config struct {
	MaxInFlight        int
	RateBytesPerSecond int64
	BurstBytes         int64
	AgingAfter         time.Duration
	UrgentBurst        int
	Adaptive           bool
	MinInFlight        int
	// AdaptiveNetwork is a separate, bounded, verified-feedback mode. Adaptive
	// retains the original success-count AIMD behavior for existing callers.
	AdaptiveNetwork bool
	Network         NetworkConfig
}

type TaskConfig struct {
	ID                 string
	Priority           Priority
	Weight             int
	MaxInFlight        int
	RateBytesPerSecond int64
}

type Candidate struct {
	TaskID     string
	ChunkIndex int
	Bytes      int64
}

type Permit struct {
	ID         uint64
	TaskID     string
	ChunkIndex int
	Bytes      int64
}

type chunkKey struct {
	taskID string
	index  int
}

type Sample struct {
	Bytes      int64
	Duration   time.Duration
	Failed     bool // Transport/congestion feedback only; never security trust.
	Verified   bool // Set only after the current assignment's receipt was verified.
	Failure    FailureKind
	AgentID    string
	ObservedAt time.Time
}

type Snapshot struct {
	InFlight           int
	Window             int
	Maximum            int
	Grants             uint64
	CancelledGrants    uint64
	AgedGrants         uint64
	EWMALatencyMS      float64
	EWMABytesPerSecond float64
	TaskInFlight       map[string]int
	Network            *NetworkSnapshot           `json:"network,omitempty"`
	GlobalLimiter      LimiterSnapshot            `json:"global_limiter"`
	TaskLimiters       map[string]LimiterSnapshot `json:"task_limiters"`
}

type task struct {
	config       TaskConfig
	inFlight     int
	service      float64
	waitingSince time.Time
	limiter      *Limiter
}

type Controller struct {
	mu              sync.Mutex
	config          Config
	tasks           map[string]*task
	permits         map[uint64]Permit
	permitMeta      map[uint64]permitMetadata
	active          map[chunkKey]uint64
	globalLimiter   *Limiter
	nextID          uint64
	urgentRun       int
	window          int
	goodSamples     int
	agedGrants      uint64
	cancelledGrants uint64
	latencyMS       float64
	throughput      float64
	network         *networkController
}

type permitMetadata struct {
	previousUrgentRun int
	aged              bool
	agentID           string
}

func New(cfg Config) (*Controller, error) {
	if cfg.MaxInFlight < 0 || cfg.MinInFlight < 0 || cfg.AgingAfter < 0 || cfg.UrgentBurst < 0 {
		return nil, errors.New("QoS concurrency, aging and burst values must be non-negative")
	}
	if cfg.MinInFlight == 0 {
		cfg.MinInFlight = 1
	}
	if cfg.MaxInFlight > 0 && cfg.MinInFlight > cfg.MaxInFlight {
		return nil, errors.New("QoS minimum concurrency exceeds maximum")
	}
	if cfg.AdaptiveNetwork {
		if cfg.Adaptive || cfg.MaxInFlight == 0 {
			return nil, errors.New("network adaptation requires a finite max-inflight and cannot combine with legacy adaptation")
		}
		var err error
		cfg.Network, err = normalizeNetworkConfig(cfg.Network)
		if err != nil {
			return nil, err
		}
	}
	if cfg.AgingAfter == 0 {
		cfg.AgingAfter = time.Second
	}
	if cfg.UrgentBurst == 0 {
		cfg.UrgentBurst = 4
	}
	limiter, err := NewLimiter(cfg.RateBytesPerSecond, cfg.BurstBytes)
	if err != nil {
		return nil, err
	}
	window := cfg.MaxInFlight
	if window == 0 {
		window = int(^uint(0) >> 1)
	}
	if cfg.Adaptive || cfg.AdaptiveNetwork {
		window = cfg.MinInFlight
	}
	c := &Controller{config: cfg, tasks: make(map[string]*task), permits: make(map[uint64]Permit), permitMeta: make(map[uint64]permitMetadata), active: make(map[chunkKey]uint64), globalLimiter: limiter, window: window}
	if cfg.AdaptiveNetwork {
		c.network = newNetworkController(cfg)
	}
	return c, nil
}

// Register installs an immutable task budget. Duplicate IDs are rejected so a
// live task cannot silently change identity, rate, or priority during a resume.
func (c *Controller) Register(cfg TaskConfig) error {
	if cfg.ID == "" || cfg.Weight < 0 || cfg.MaxInFlight < 0 || cfg.RateBytesPerSecond < 0 {
		return errors.New("invalid QoS task ID, weight, concurrency or rate")
	}
	if cfg.Priority == "" {
		cfg.Priority = PriorityNormal
	}
	if cfg.Priority != PriorityBackground && cfg.Priority != PriorityNormal && cfg.Priority != PriorityUrgent {
		return fmt.Errorf("invalid QoS priority %q", cfg.Priority)
	}
	if cfg.Weight == 0 {
		cfg.Weight = 1
	}
	if cfg.Weight > 1024 {
		return errors.New("QoS weight exceeds 1024")
	}
	limiter, err := NewLimiter(cfg.RateBytesPerSecond, c.config.BurstBytes)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.tasks[cfg.ID]; exists {
		return errors.New("QoS task already registered")
	}
	service := 0.0
	first := true
	for _, existing := range c.tasks {
		if first || existing.service < service {
			service = existing.service
			first = false
		}
	}
	c.tasks[cfg.ID] = &task{config: cfg, service: service, limiter: limiter}
	return nil
}

// Next is nonblocking. The caller supplies only chunks whose existing security
// scheduler has an eligible Agent. A grant starts no lease and sends no task;
// release it if publication fails. One grant per call lets the owner process
// results, cancellation and trusted-key updates between assignments.
func (c *Controller) Next(now time.Time, candidates []Candidate) []Permit {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.network != nil {
		c.checkNetworkIdle(&c.network.global, "", now)
		c.window = c.network.global.window
	}
	if c.network != nil && c.network.paused {
		return nil
	}
	byTask := make(map[string]Candidate)
	for _, candidate := range candidates {
		t, exists := c.tasks[candidate.TaskID]
		if !exists || candidate.Bytes <= 0 || candidate.ChunkIndex < 0 {
			continue
		}
		if _, busy := c.active[chunkKey{candidate.TaskID, candidate.ChunkIndex}]; busy {
			continue
		}
		if prior, ok := byTask[candidate.TaskID]; !ok || candidate.ChunkIndex < prior.ChunkIndex {
			byTask[candidate.TaskID] = candidate
		}
		if t.waitingSince.IsZero() {
			t.waitingSince = now
		}
	}
	for id, t := range c.tasks {
		if _, waiting := byTask[id]; !waiting {
			t.waitingSince = time.Time{}
		}
	}
	if len(c.permits) >= c.window {
		if c.network != nil && len(byTask) > 0 {
			c.network.global.epoch.demand = true
		}
		return nil
	}
	ids := make([]string, 0, len(byTask))
	for id := range byTask {
		if c.tasks[id].config.MaxInFlight == 0 || c.tasks[id].inFlight < c.tasks[id].config.MaxInFlight {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return nil
	}
	selected := ""
	aged := false
	for _, id := range ids {
		t := c.tasks[id]
		if now.Sub(t.waitingSince) >= c.config.AgingAfter && (selected == "" || t.waitingSince.Before(c.tasks[selected].waitingSince)) {
			selected, aged = id, true
		}
	}
	if selected == "" {
		// Urgent jobs get a bounded dispatch burst. After it, one waiting
		// lower-priority job must run, even if urgent chunks are very small.
		preferUrgent, preferOther := false, false
		for _, id := range ids {
			if c.tasks[id].config.Priority == PriorityUrgent {
				preferUrgent = true
			} else {
				preferOther = true
			}
		}
		urgent := preferUrgent && (!preferOther || c.urgentRun < c.config.UrgentBurst)
		best := 0.0
		for _, id := range ids {
			t := c.tasks[id]
			if urgent && t.config.Priority != PriorityUrgent {
				continue
			}
			if !urgent && preferOther && t.config.Priority == PriorityUrgent {
				continue
			}
			finish := t.service + float64(byTask[id].Bytes)/effectiveWeight(t.config)
			if selected == "" || finish < best {
				selected, best = id, finish
			}
		}
	}
	t := c.tasks[selected]
	candidate := byTask[selected]
	c.nextID++
	permit := Permit{ID: c.nextID, TaskID: selected, ChunkIndex: candidate.ChunkIndex, Bytes: candidate.Bytes}
	c.permits[permit.ID], c.active[chunkKey{candidate.TaskID, candidate.ChunkIndex}] = permit, permit.ID
	c.permitMeta[permit.ID] = permitMetadata{previousUrgentRun: c.urgentRun, aged: aged}
	t.inFlight++
	t.service += float64(candidate.Bytes) / effectiveWeight(t.config)
	t.waitingSince = time.Time{}
	if t.config.Priority == PriorityUrgent {
		c.urgentRun++
	} else {
		c.urgentRun = 0
	}
	if aged {
		c.agedGrants++
	}
	return []Permit{permit}
}

// Release is idempotent, and ignores a modified or stale permit.
func (c *Controller) Release(permit Permit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releaseLocked(permit)
}

func (c *Controller) releaseLocked(permit Permit) bool {
	stored, exists := c.permits[permit.ID]
	if !exists || stored != permit {
		return false
	}
	c.releaseAgentLocked(c.permitMeta[permit.ID].agentID)
	delete(c.permits, permit.ID)
	delete(c.permitMeta, permit.ID)
	delete(c.active, chunkKey{permit.TaskID, permit.ChunkIndex})
	c.tasks[permit.TaskID].inFlight--
	return true
}

// Cancel refunds a permit that never reached publication, including virtual
// byte service. Call it before requesting the next grant to also restore the
// previous urgent burst counter. Completed/published work uses Release.
func (c *Controller) Cancel(permit Permit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stored, exists := c.permits[permit.ID]
	if !exists || stored != permit {
		return
	}
	meta := c.permitMeta[permit.ID]
	c.releaseAgentLocked(meta.agentID)
	t := c.tasks[permit.TaskID]
	t.service = max(0, t.service-float64(permit.Bytes)/effectiveWeight(t.config))
	t.inFlight--
	if permit.ID == c.nextID {
		c.urgentRun = meta.previousUrgentRun
	}
	if meta.aged {
		c.agedGrants--
	}
	c.cancelledGrants++
	delete(c.permits, permit.ID)
	delete(c.permitMeta, permit.ID)
	delete(c.active, chunkKey{permit.TaskID, permit.ChunkIndex})
}

func effectiveWeight(cfg TaskConfig) float64 {
	multiplier := 1
	if cfg.Priority == PriorityNormal {
		multiplier = 2
	}
	if cfg.Priority == PriorityUrgent {
		multiplier = 4
	}
	return float64(cfg.Weight * multiplier)
}

func (c *Controller) Reader(ctx context.Context, taskID string, reader io.Reader) io.Reader {
	c.mu.Lock()
	t := c.tasks[taskID]
	c.mu.Unlock()
	if t == nil {
		return &errorReader{err: errors.New("unregistered QoS task")}
	}
	return CombinedReader(ctx, reader, t.limiter, c.globalLimiter)
}

// Observe uses AIMD to bound an opt-in concurrency window; queued or rate-limit
// wait time must not be reported as an Agent failure.
func (c *Controller) Observe(sample Sample) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.observeLocked(sample)
}

func (c *Controller) observeLocked(sample Sample) {
	if c.network != nil {
		c.observeNetworkLocked(sample)
		return
	}
	if sample.Duration > 0 {
		latency := float64(sample.Duration) / float64(time.Millisecond)
		throughput := float64(sample.Bytes) / sample.Duration.Seconds()
		if c.latencyMS == 0 {
			c.latencyMS, c.throughput = latency, throughput
		} else {
			c.latencyMS = .3*latency + .7*c.latencyMS
			c.throughput = .3*throughput + .7*c.throughput
		}
	}
	if !c.config.Adaptive {
		return
	}
	if sample.Failed {
		c.window = max(c.config.MinInFlight, c.window/2)
		c.goodSamples = 0
		return
	}
	c.goodSamples++
	if c.goodSamples >= c.window && (c.config.MaxInFlight == 0 || c.window < c.config.MaxInFlight) {
		c.window++
		c.goodSamples = 0
	}
}

func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := Snapshot{InFlight: len(c.permits), Window: c.window, Maximum: c.config.MaxInFlight, Grants: c.nextID - c.cancelledGrants, CancelledGrants: c.cancelledGrants, AgedGrants: c.agedGrants, EWMALatencyMS: c.latencyMS, EWMABytesPerSecond: c.throughput, TaskInFlight: make(map[string]int), GlobalLimiter: c.globalLimiter.Snapshot(), TaskLimiters: make(map[string]LimiterSnapshot)}
	for id, t := range c.tasks {
		result.TaskInFlight[id] = t.inFlight
		result.TaskLimiters[id] = t.limiter.Snapshot()
	}
	if c.network != nil {
		snapshot := c.networkSnapshotLocked()
		result.Network = &snapshot
	}
	return result
}

type errorReader struct{ err error }

func (r *errorReader) Read(_ []byte) (int, error) { return 0, r.err }
