package qos

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fastNetworkConfig() Config {
	return Config{MaxInFlight: 4, MinInFlight: 1, AdaptiveNetwork: true, Network: NetworkConfig{Interval: 10 * time.Millisecond, Cooldown: 20 * time.Millisecond, IdleAfter: time.Second, WarmupSamples: 2, IncreaseAfter: 2, DecreaseAfter: 2, Alpha: 1}}
}

func demand(c *Controller) {
	c.mu.Lock()
	c.network.global.epoch.demand = true
	for _, a := range c.network.agents {
		a.epoch.demand = true
	}
	c.mu.Unlock()
}
func observeGood(c *Controller, now time.Time, bytes int64, d time.Duration, id string) {
	demand(c)
	c.Observe(Sample{Verified: true, Bytes: bytes, Duration: d, ObservedAt: now, AgentID: id})
}

func TestNetworkExplicitModeAndBounds(t *testing.T) {
	for _, cfg := range []Config{{AdaptiveNetwork: true}, {AdaptiveNetwork: true, Adaptive: true, MaxInFlight: 4}, {AdaptiveNetwork: true, MaxInFlight: 2, MinInFlight: 3}, {AdaptiveNetwork: true, MaxInFlight: 2, Network: NetworkConfig{Alpha: math.NaN()}}, {AdaptiveNetwork: true, MaxInFlight: 2, Network: NetworkConfig{Interval: time.Second, Cooldown: time.Millisecond}}} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("invalid opt-in config accepted: %+v", cfg)
		}
	}
	legacy := controllerForTest(t, Config{}, TaskConfig{ID: "x"})
	for i := 0; i < 10; i++ {
		if len(legacy.Next(time.Now(), []Candidate{{TaskID: "x", ChunkIndex: i, Bytes: 1}})) != 1 {
			t.Fatal("legacy zero changed from unlimited")
		}
	}
	old := controllerForTest(t, Config{Adaptive: true, MaxInFlight: 4}, TaskConfig{ID: "x"})
	old.Observe(Sample{Bytes: 1, Duration: time.Second})
	if old.Snapshot().Window != 2 {
		t.Fatal("legacy adaptive behavior changed")
	}
	c := controllerForTest(t, fastNetworkConfig(), TaskConfig{ID: "x"})
	now := time.Now()
	for i := 0; i < 60; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "")
	}
	if got := c.Snapshot().Window; got != 4 {
		t.Fatalf("stable demand window=%d", got)
	}
	for _, d := range c.Snapshot().Network.Decisions {
		if d.Window < 1 || d.Window > 4 {
			t.Fatalf("escaped configured limits: %+v", d)
		}
	}
}

func TestNetworkHysteresisCooldownNoDemandAndRateCap(t *testing.T) {
	cfg := fastNetworkConfig()
	cfg.Network.Alpha = .5
	c := controllerForTest(t, cfg, TaskConfig{ID: "x"})
	now := time.Now()
	// Plenty of valid completions with no waiting work cannot increase admission.
	for i := 0; i < 8; i++ {
		c.Observe(Sample{Verified: true, Bytes: 1000, Duration: 10 * time.Millisecond, ObservedAt: now.Add(time.Duration(i) * 30 * time.Millisecond)})
	}
	if c.Snapshot().Window != 1 {
		t.Fatal("idle/no-demand successes increased window")
	}
	for i := 8; i < 16; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "")
	}
	before := c.Snapshot().Window
	c.Observe(Sample{Failed: true, Failure: FailureTransport, ObservedAt: now.Add(480 * time.Millisecond)})
	if c.Snapshot().Window != before {
		t.Fatal("one operational loss bypassed hysteresis")
	}
	for i := 0; i < 5; i++ {
		c.Observe(Sample{Failed: true, Failure: FailureTransport, ObservedAt: now.Add(time.Duration(510+i*30) * time.Millisecond)})
	}
	if c.Snapshot().Window >= before {
		t.Fatal("sustained operational loss did not reduce window")
	}
	last := c.Snapshot().Window
	for i := 0; i < 30; i++ {
		observeGood(c, now.Add(time.Duration(700+i)*time.Millisecond), 1000, time.Millisecond, "")
	}
	if c.Snapshot().Window > last+1 {
		t.Fatal("sub-interval completions defeated cooldown")
	}
	// Configured byte cap remains unchanged; a saturated cap suppresses probes.
	rateCfg := fastNetworkConfig()
	rateCfg.RateBytesPerSecond = 1000
	r := controllerForTest(t, rateCfg, TaskConfig{ID: "x"})
	for i := 0; i < 10; i++ {
		observeGood(r, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "")
	}
	if r.Snapshot().Window != 1 || r.config.RateBytesPerSecond != 1000 {
		t.Fatal("network probes ignored or altered user bandwidth cap")
	}
}

func TestNetworkExcludesStorageSecurityUnverifiedUnavailableAndPaused(t *testing.T) {
	c := controllerForTest(t, fastNetworkConfig(), TaskConfig{ID: "x"})
	now := time.Now()
	for i := 0; i < 8; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "")
	}
	before := c.Snapshot().Network.Global
	for _, s := range []Sample{{Bytes: 1000, Duration: time.Second}, {Failed: true}, {Verified: true, Bytes: 1000, Duration: time.Second, Failure: FailureStorage}, {Failed: true, Failure: FailureStorage}, {Failed: true, Failure: FailureSecurity}, {Failed: true, Failure: FailureCancelled}, {Failed: true, Failure: FailureUnavailable}} {
		s.ObservedAt = now.Add(300 * time.Millisecond)
		c.Observe(s)
	}
	after := c.Snapshot().Network.Global
	if before.Window != after.Window || before.Measured.VerifiedBytes != after.Measured.VerifiedBytes || before.Measured.TransportLosses != after.Measured.TransportLosses || before.Measured.LatencyMS != after.Measured.LatencyMS || after.Measured.ExcludedSamples-before.Measured.ExcludedSamples != 7 {
		t.Fatal("non-network outcome changed network measurements or window")
	}
	if err := c.UpdateAgent(AgentConfig{ID: "offline", Capacity: 4, Authenticated: true, Eligible: true, LastSeen: now, HeartbeatTTL: time.Millisecond}, now); err != nil {
		t.Fatal(err)
	}
	c.Observe(Sample{Failed: true, Failure: FailureTransport, AgentID: "offline", ObservedAt: now.Add(time.Second)})
	if c.Snapshot().Network.Global.Measured.TransportLosses != before.Measured.TransportLosses {
		t.Fatal("offline Agent punished shared network")
	}
	c.SetPaused(true, now.Add(time.Second))
	if len(c.Next(now.Add(time.Second), []Candidate{{TaskID: "x", ChunkIndex: 0, Bytes: 1000}})) != 0 {
		t.Fatal("paused network dispatched")
	}
	observeGood(c, now.Add(1100*time.Millisecond), 1000, 10*time.Millisecond, "")
	c.SetPaused(false, now.Add(1200*time.Millisecond))
	if c.Snapshot().Window != 1 || !c.Snapshot().Network.Global.Warmup {
		t.Fatal("resume lacked fresh minimum/warmup")
	}
}

func TestNetworkAgentCapacityBindingAndDuplicateCredit(t *testing.T) {
	c := controllerForTest(t, fastNetworkConfig(), TaskConfig{ID: "x"})
	now := time.Now()
	if err := c.UpdateAgent(AgentConfig{ID: "fake", Capacity: 99, Eligible: true, LastSeen: now, HeartbeatTTL: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	if c.AgentAdmission("fake", now) != "adaptive_unavailable" {
		t.Fatal("unauthenticated capacity admitted")
	}
	for _, id := range []string{"a", "b"} {
		if err := c.UpdateAgent(AgentConfig{ID: id, Capacity: 2, Authenticated: true, Eligible: true, LastSeen: now, HeartbeatTTL: time.Hour}, now); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 16; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "a")
	}
	if c.Snapshot().Network.Agents["a"].Window != 2 {
		t.Fatal("Agent window did not reach authenticated ceiling")
	}
	for i := 0; i < 2; i++ {
		p := c.Next(now, []Candidate{{TaskID: "x", ChunkIndex: i, Bytes: 1000}})[0]
		if err := c.BindAgent(p, "a", now); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := c.BindAgent(p, "a", now); err != nil {
				t.Fatal("same binding not idempotent")
			}
		}
	}
	if c.AgentAdmission("a", now) != "adaptive_window" || c.AgentAdmission("b", now) != "" {
		t.Fatal("busy Agent blocked free Agent or exceeded ceiling")
	}
	c.mu.Lock()
	var p Permit
	for _, active := range c.permits {
		p = active
		break
	}
	c.mu.Unlock()
	before := c.Snapshot().Network.Global.Measured.VerifiedSamples
	if !c.Complete(p, Sample{Verified: true, Duration: 10 * time.Millisecond, ObservedAt: now.Add(time.Second), AgentID: "a"}) || c.Complete(p, Sample{Verified: true, Duration: time.Millisecond, ObservedAt: now.Add(time.Second), AgentID: "a"}) {
		t.Fatal("duplicate completion credit")
	}
	if c.Snapshot().Network.Global.Measured.VerifiedSamples != before+1 {
		t.Fatal("completion lost or duplicated verified measurement")
	}
	if err := c.UpdateAgent(AgentConfig{ID: "a", Capacity: 1, Authenticated: true, Eligible: true, LastSeen: now, HeartbeatTTL: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	if c.Snapshot().Network.Agents["a"].Window > 1 || c.AgentAdmission("a", now) != "adaptive_window" {
		t.Fatal("capacity decrease bypassed drain")
	}
}

func TestNetworkCheckpointAuthenticationLimitsAndFreshWarmup(t *testing.T) {
	c := controllerForTest(t, fastNetworkConfig(), TaskConfig{ID: "x", Weight: 2})
	now := time.Now()
	for i := 0; i < 12; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "")
	}
	p := c.Next(now, []Candidate{{TaskID: "x", ChunkIndex: 0, Bytes: 1000}})[0]
	c.Release(p)
	path := filepath.Join(t.TempDir(), "qos.json")
	key := bytes.Repeat([]byte{7}, 32)
	if err := c.SaveCheckpoint(path, "plan", key); err != nil {
		t.Fatal(err)
	}
	view, err := ReadCheckpointSnapshot(path, "plan", key)
	if err != nil || view.Global.Window != c.Snapshot().Window || view.Global.Measured.VerifiedBytes != c.Snapshot().Network.Global.Measured.VerifiedBytes {
		t.Fatalf("authenticated viewer snapshot differs: %v", err)
	}
	if _, err := ReadCheckpointSnapshot(path, "foreign", key); err == nil {
		t.Fatal("viewer accepted cross-plan feedback")
	}
	newController := func(cfg Config) *Controller { return controllerForTest(t, cfg, TaskConfig{ID: "x", Weight: 2}) }
	r := newController(fastNetworkConfig())
	if err := r.RestoreCheckpoint(path, "plan", key); err != nil {
		t.Fatal(err)
	}
	if r.Snapshot().Window != 1 || !r.Snapshot().Network.Global.Warmup || r.Snapshot().Network.Global.Measured.VerifiedBytes != c.Snapshot().Network.Global.Measured.VerifiedBytes || r.tasks["x"].service != c.tasks["x"].service {
		t.Fatal("restore reset historical measurements/fairness or reused stale window")
	}
	if err := newController(fastNetworkConfig()).RestoreCheckpoint(path, "foreign", key); err == nil {
		t.Fatal("cross-plan checkpoint accepted")
	}
	other := fastNetworkConfig()
	other.MaxInFlight = 5
	if err := newController(other).RestoreCheckpoint(path, "plan", key); err == nil {
		t.Fatal("resume silently changed maximum")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err = json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	v["next_permit_id"] = float64(9999)
	b, _ = json.Marshal(v)
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := newController(fastNetworkConfig()).RestoreCheckpoint(path, "plan", key); err == nil {
		t.Fatal("tampered checkpoint accepted")
	}
}

func TestNetworkRepresentationBytesOverrideUntrustedOrLogicalClaims(t *testing.T) {
	c := controllerForTest(t, fastNetworkConfig(), TaskConfig{ID: "x"})
	now := time.Now()
	// This fixture represents two encoded shards of an independently declared
	// 10-byte logical file. Network accounting must count actual delivered
	// representations (8+8), never file bytes or a reconstructed n-shard group.
	for i := 0; i < 2; i++ {
		p := c.Next(now, []Candidate{{TaskID: "x", ChunkIndex: i, Bytes: 8}})[0]
		if !c.Complete(p, Sample{Verified: true, Bytes: 10, Duration: 20 * time.Millisecond, ObservedAt: now.Add(time.Duration(i+1) * 30 * time.Millisecond)}) {
			t.Fatal("live representation rejected")
		}
	}
	s := c.Snapshot().Network.Global.Measured
	if s.VerifiedBytes != 16 || s.VerifiedSamples != 2 {
		t.Fatalf("claims/reconstruction affected actual bytes: %+v", s)
	}
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("verified_representation_bytes")) || bytes.Contains(b, []byte("verified_payload_bytes")) {
		t.Fatalf("encoded bytes mislabeled as logical payload: %s", b)
	}
}

func TestNetworkIdleAndRejoinStartFreshWithoutFailureCredit(t *testing.T) {
	c := controllerForTest(t, fastNetworkConfig(), TaskConfig{ID: "x"})
	now := time.Now()
	for i := 0; i < 16; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "")
	}
	before := c.Snapshot().Network.Global.Measured
	p := c.Next(now.Add(2*time.Second), []Candidate{{TaskID: "x", ChunkIndex: 0, Bytes: 1000}})
	if len(p) != 1 || c.Snapshot().Window != 1 || !c.Snapshot().Network.Global.Warmup || c.Snapshot().Network.Global.Measured.TransportLosses != before.TransportLosses {
		t.Fatal("idle reused stale concurrency or counted network loss")
	}
	c.Cancel(p[0])
	if err := c.UpdateAgent(AgentConfig{ID: "a", Capacity: 3, Authenticated: true, Eligible: true, LastSeen: now, HeartbeatTTL: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		observeGood(c, now.Add(time.Duration(i)*30*time.Millisecond), 1000, 10*time.Millisecond, "a")
	}
	if err := c.UpdateAgent(AgentConfig{ID: "a", Capacity: 3, Authenticated: true, Eligible: false, LastSeen: now, HeartbeatTTL: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	if c.AgentAdmission("a", now) != "adaptive_unavailable" {
		t.Fatal("isolation ignored")
	}
	if err := c.UpdateAgent(AgentConfig{ID: "a", Capacity: 3, Authenticated: true, Eligible: true, LastSeen: now, HeartbeatTTL: time.Hour}, now); err != nil {
		t.Fatal(err)
	}
	if s := c.Snapshot().Network.Agents["a"]; s.Window != 1 || !s.Warmup {
		t.Fatalf("rejoin reused stale capacity: %+v", s)
	}
}

func TestLimiterSnapshotCountsRealReaderAdmissionAndCancellation(t *testing.T) {
	l, _ := NewLimiter(10000, 100)
	if _, err := io.Copy(io.Discard, l.Reader(context.Background(), bytes.NewReader(make([]byte, 1000)))); err != nil {
		t.Fatal(err)
	}
	s := l.Snapshot()
	if s.RateBytesPerSecond != 10000 || s.BurstBytes != 100 || s.ChargedBytes != 1000 || s.WaitedRequests == 0 || s.WaitNanoseconds < 50*uint64(time.Millisecond) || s.CurrentWaiters != 0 {
		t.Fatalf("paced reader telemetry missing: %+v", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err := l.WaitN(ctx, 100); err == nil {
		t.Fatal("expected paced cancellation")
	}
	s = l.Snapshot()
	if s.CancelledWaits == 0 || s.CurrentWaiters != 0 {
		t.Fatalf("cancelled wait telemetry missing: %+v", s)
	}
	u, _ := NewLimiter(0, 0)
	_, _ = io.Copy(io.Discard, u.Reader(context.Background(), bytes.NewReader(make([]byte, 17))))
	if s := u.Snapshot(); s.ChargedBytes != 17 || s.WaitNanoseconds != 0 || s.WaitedRequests != 0 {
		t.Fatalf("unlimited reader fabricated wait: %+v", s)
	}
	// The DTO preserves the exact configured integer even when float token math
	// cannot exactly represent the largest valid int64 rate.
	large, _ := NewLimiter(math.MaxInt64, 0)
	if large.Snapshot().RateBytesPerSecond != math.MaxInt64 {
		t.Fatal("configured rate lost in telemetry float conversion")
	}
}

func TestNetworkHTTPDelayBandwidthLossStorageAndRecovery(t *testing.T) {
	payload := bytes.Repeat([]byte("verified-payload-"), 1024)
	expected := sha256.Sum256(payload)
	var delay atomic.Int64
	delay.Store(int64(10 * time.Millisecond))
	var mode atomic.Int32
	var bandwidth atomic.Pointer[Limiter]
	l, _ := NewLimiter(1<<20, 1024)
	bandwidth.Store(l)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode.Load() == 2 {
			w.WriteHeader(http.StatusInsufficientStorage)
			return
		}
		if mode.Load() == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		time.Sleep(time.Duration(delay.Load()))
		_, _ = io.Copy(w, bandwidth.Load().Reader(r.Context(), bytes.NewReader(payload)))
	}))
	defer srv.Close()
	cfg := fastNetworkConfig()
	cfg.Network.Interval = 30 * time.Millisecond
	cfg.Network.Cooldown = 60 * time.Millisecond
	cfg.Network.IdleAfter = 3 * time.Second
	c := controllerForTest(t, cfg, TaskConfig{ID: "urgent", Priority: PriorityUrgent}, TaskConfig{ID: "background", Priority: PriorityBackground})
	index := 0
	counts := map[string]int{}
	runBatch := func() {
		now := time.Now()
		var permits []Permit
		for {
			p := c.Next(now, []Candidate{{TaskID: "urgent", ChunkIndex: index, Bytes: int64(len(payload))}, {TaskID: "background", ChunkIndex: index, Bytes: int64(len(payload))}})
			if len(p) == 0 {
				break
			}
			permits = append(permits, p[0])
			counts[p[0].TaskID]++
			index++
		}
		var wg sync.WaitGroup
		for _, p := range permits {
			wg.Add(1)
			go func(p Permit) {
				defer wg.Done()
				started := time.Now()
				resp, err := srv.Client().Get(srv.URL)
				s := Sample{Duration: time.Since(started), ObservedAt: time.Now()}
				if err != nil {
					s.Failed = true
					s.Failure = FailureTransport
				} else {
					b, e := io.ReadAll(resp.Body)
					resp.Body.Close()
					s.Duration = time.Since(started)
					s.ObservedAt = time.Now()
					if resp.StatusCode == http.StatusInsufficientStorage {
						s.Failed = true
						s.Failure = FailureStorage
					} else if e == nil && sha256.Sum256(b) == expected {
						s.Verified = true
					} else {
						s.Failed = true
						s.Failure = FailureTransport
					}
				}
				if !c.Complete(p, s) {
					t.Error("live HTTP permit completion rejected")
				}
			}(p)
		}
		wg.Wait()
	}
	for i := 0; i < 10; i++ {
		runBatch()
	}
	healthy := c.Snapshot().Window
	t.Logf("healthy epoch: %+v baseline_latency=%f baseline_rate=%f", c.Snapshot().Network.Global, c.network.global.baselineLatency, c.network.global.baselineRate)
	if healthy <= 1 {
		t.Fatalf("real healthy payload path never probed: %+v", c.Snapshot().Network)
	}
	// Confirm a slower shared payload path from both latency and verified rate.
	delay.Store(int64(100 * time.Millisecond))
	slow, _ := NewLimiter(64<<10, 512)
	bandwidth.Store(slow)
	for i := 0; i < 5; i++ {
		runBatch()
	}
	degraded := c.Snapshot().Window
	t.Logf("degraded epoch: %+v baseline_latency=%f baseline_rate=%f", c.Snapshot().Network.Global, c.network.global.baselineLatency, c.network.global.baselineRate)
	if degraded >= healthy {
		t.Fatalf("delay/bandwidth degradation did not reduce window: healthy=%d slow=%d", healthy, degraded)
	}
	before := c.Snapshot().Network.Global.Measured
	mode.Store(2)
	for i := 0; i < 3; i++ {
		runBatch()
	}
	after := c.Snapshot().Network.Global.Measured
	if before.VerifiedBytes != after.VerifiedBytes || before.TransportLosses != after.TransportLosses || before.LatencyMS != after.LatencyMS {
		t.Fatal("HTTP storage rejection penalized network")
	}
	mode.Store(1)
	for i := 0; i < 4; i++ {
		runBatch()
		time.Sleep(35 * time.Millisecond)
	}
	if c.Snapshot().Network.Global.Measured.TransportLosses <= before.TransportLosses {
		t.Fatal("controlled socket loss not measured")
	}
	mode.Store(0)
	delay.Store(int64(10 * time.Millisecond))
	fast, _ := NewLimiter(1<<20, 1024)
	bandwidth.Store(fast)
	for i := 0; i < 18; i++ {
		runBatch()
	}
	if c.Snapshot().Window <= degraded {
		t.Fatalf("healthy network did not recover: %+v", c.Snapshot().Network.Global)
	}
	if counts["background"] == 0 || counts["urgent"] == 0 {
		t.Fatalf("real network admission starved priority: %v", counts)
	}
	for _, d := range c.Snapshot().Network.Decisions {
		if d.Window < 1 || d.Window > 4 {
			t.Fatalf("network window escaped hard cap: %+v", d)
		}
	}
	t.Logf("local controlled HTTP measurements (functional evidence only): healthy=%d degraded=%d recovered=%d counts=%v verified_bytes=%d", healthy, degraded, c.Snapshot().Window, counts, c.Snapshot().Network.Global.Measured.VerifiedBytes)
	// Cancellation remains a local control event, outside loss measurements.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	_, _ = srv.Client().Do(req)
}
