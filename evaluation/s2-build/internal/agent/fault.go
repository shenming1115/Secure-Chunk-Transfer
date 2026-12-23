package agent

import (
	"io"
	"math/rand"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/qos"
)

type FaultConfig struct {
	Slow               time.Duration
	TamperRate         float64
	DropRate           float64
	DropFirst          int
	ForgeCompletedRate float64
	StaleDelay         time.Duration
	ReplayRate         float64
	MetadataTamperRate float64
	OnOffPeriod        int
	OnOffMalicious     int
	ClaimedAgentID     string
	Window             *FaultWindow

	// S2 injections; see s2_injection.go. All off at their zero values.
	StaleContentRate    float64
	StaleContent        io.ReaderAt
	StaleBundleRate     float64
	StaleBundle         *StaleBundle
	MetadataTamperField string
	// RateLimit throttles chunk downloads (slow-but-honest Agent); nil is off.
	RateLimit *qos.Limiter
	// Log records actual injections for analysis only; nil is off.
	Log *FaultLog
}

// FaultWindow is an evaluation-only, wall-clock-bounded fault. The coordinator
// never receives this oracle; only the Agent fault injector uses it.
type FaultWindow struct {
	StartAt    time.Time
	Duration   time.Duration
	DropRate   float64
	TamperRate float64
}

type FaultInjector struct {
	config         FaultConfig
	mu             sync.Mutex
	rng            *rand.Rand
	onOffSequence  int
	dropsRemaining int
	now            func() time.Time
}

func NewFaultInjector(config FaultConfig, seed int64) *FaultInjector {
	if seed == 0 {
		seed = time.Now().UnixNano()
	}
	return &FaultInjector{
		config:         config,
		rng:            rand.New(rand.NewSource(seed)),
		dropsRemaining: max(config.DropFirst, 0),
		now:            time.Now,
	}
}

func (f *FaultInjector) Config() FaultConfig {
	if f == nil {
		return FaultConfig{}
	}
	return f.config
}

func (f *FaultInjector) ShouldDrop() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.windowActive() {
		return f.draw(f.config.Window.DropRate)
	}
	if f.dropsRemaining > 0 {
		f.dropsRemaining--
		return true
	}
	return f.draw(f.config.DropRate)
}

func (f *FaultInjector) ShouldTamper() bool {
	if f != nil && f.config.Window != nil {
		f.mu.Lock()
		if f.windowActive() {
			answer := f.draw(f.config.Window.TamperRate)
			f.mu.Unlock()
			return answer
		}
		f.mu.Unlock()
	}
	if f != nil && f.config.OnOffPeriod > 0 && f.config.OnOffMalicious > 0 {
		f.mu.Lock()
		position := f.onOffSequence % f.config.OnOffPeriod
		f.onOffSequence++
		f.mu.Unlock()
		return position < f.config.OnOffMalicious
	}
	return f.decide(f.config.TamperRate)
}

func (f *FaultInjector) ShouldTamperMetadata() bool {
	return f.decide(f.config.MetadataTamperRate)
}

func (f *FaultInjector) ClaimedAgentID(actual string) string {
	if f == nil || f.config.ClaimedAgentID == "" {
		return actual
	}
	return f.config.ClaimedAgentID
}

func (f *FaultInjector) ShouldForgeCompleted() bool {
	return f.decide(f.config.ForgeCompletedRate)
}

func (f *FaultInjector) ShouldReplay() bool {
	return f.decide(f.config.ReplayRate)
}

func (f *FaultInjector) SlowDelay() time.Duration {
	if f == nil {
		return 0
	}
	return f.config.Slow
}

func (f *FaultInjector) StaleDelay() time.Duration {
	if f == nil {
		return 0
	}
	return f.config.StaleDelay
}

func (f *FaultInjector) decide(rate float64) bool {
	if f == nil || rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.draw(rate)
}

// Call only while holding f.mu.
func (f *FaultInjector) windowActive() bool {
	w := f.config.Window
	if w == nil || w.Duration <= 0 || w.StartAt.IsZero() {
		return false
	}
	now := f.now()
	return !now.Before(w.StartAt) && now.Before(w.StartAt.Add(w.Duration))
}

// Call only while holding f.mu.
func (f *FaultInjector) draw(rate float64) bool {
	if rate <= 0 {
		return false
	}
	if rate >= 1 {
		return true
	}
	return f.rng.Float64() < rate
}

func TamperBytes(data []byte) []byte {
	tampered := append([]byte(nil), data...)
	if len(tampered) == 0 {
		return tampered
	}
	tampered[0] ^= 0xff
	return tampered
}
