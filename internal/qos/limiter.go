package qos

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

const DefaultBurstBytes int64 = 64 << 10

// Limiter is one shared token bucket, including all concurrent streams using
// it. It limits payload bytes rather than task/chunk dispatch estimates.
type Limiter struct {
	mu              sync.Mutex
	rate            float64
	configuredRate  int64
	burst           int64
	tokens          float64
	updated         time.Time
	waiters         []*byteWaiter
	chargedBytes    uint64
	refundedBytes   uint64
	waitedRequests  uint64
	waitNanoseconds uint64
	cancelledWaits  uint64
}

type byteWaiter struct {
	bytes    int
	ready    chan struct{}
	granted  bool
	enqueued time.Time
	waited   bool
}

// LimiterSnapshot reports token admission in the actual payload reader. Charged
// bytes include reservations later refunded; neither counter proves delivery.
// Wait time counts queue admission delay, excluding network/storage read time.
type LimiterSnapshot struct {
	RateBytesPerSecond int64  `json:"rate_bytes_per_second"`
	BurstBytes         int64  `json:"burst_bytes"`
	ChargedBytes       uint64 `json:"charged_bytes"`
	RefundedBytes      uint64 `json:"refunded_bytes"`
	WaitedRequests     uint64 `json:"waited_requests"`
	WaitNanoseconds    uint64 `json:"wait_nanoseconds"`
	CancelledWaits     uint64 `json:"cancelled_waits"`
	CurrentWaiters     int    `json:"current_waiters"`
}

func (l *Limiter) Snapshot() LimiterSnapshot {
	if l == nil {
		return LimiterSnapshot{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return LimiterSnapshot{RateBytesPerSecond: l.configuredRate, BurstBytes: l.burst, ChargedBytes: l.chargedBytes, RefundedBytes: l.refundedBytes, WaitedRequests: l.waitedRequests, WaitNanoseconds: l.waitNanoseconds, CancelledWaits: l.cancelledWaits, CurrentWaiters: len(l.waiters)}
}

func saturatedAdd(counter *uint64, n uint64) {
	if ^uint64(0)-*counter < n {
		*counter = ^uint64(0)
	} else {
		*counter += n
	}
}

func NewLimiter(rate, burst int64) (*Limiter, error) {
	if rate < 0 || burst < 0 {
		return nil, errors.New("rate and burst bytes must be non-negative")
	}
	if burst == 0 {
		burst = DefaultBurstBytes
	}
	return &Limiter{rate: float64(rate), configuredRate: rate, burst: burst, tokens: float64(burst), updated: time.Now()}, nil
}

func (l *Limiter) take(ctx context.Context, n int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l == nil {
		return nil
	}
	if l.rate == 0 {
		l.mu.Lock()
		saturatedAdd(&l.chargedBytes, uint64(n))
		l.mu.Unlock()
		return nil
	}
	w := &byteWaiter{bytes: n, ready: make(chan struct{}), enqueued: time.Now()}
	l.mu.Lock()
	l.waiters = append(l.waiters, w)
	l.mu.Unlock()
	for {
		l.mu.Lock()
		l.grant(time.Now())
		if !w.granted {
			w.waited = true
		}
		wait := time.Millisecond
		if len(l.waiters) > 0 {
			wait = time.Duration((float64(l.waiters[0].bytes) - l.tokens) / l.rate * float64(time.Second))
		}
		l.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-w.ready:
			timer.Stop()
			if err := ctx.Err(); err != nil {
				l.mu.Lock()
				saturatedAdd(&l.cancelledWaits, 1)
				l.mu.Unlock()
				l.refund(n)
				return err
			}
			return nil
		case <-ctx.Done():
			timer.Stop()
			l.mu.Lock()
			saturatedAdd(&l.cancelledWaits, 1)
			if w.granted {
				l.tokens = min(float64(l.burst), l.tokens+float64(n))
				saturatedAdd(&l.refundedBytes, uint64(n))
			} else {
				if w.waited {
					saturatedAdd(&l.waitedRequests, 1)
					saturatedAdd(&l.waitNanoseconds, uint64(max(time.Duration(0), time.Since(w.enqueued))))
				}
				for i, pending := range l.waiters {
					if pending == w {
						l.waiters = append(l.waiters[:i], l.waiters[i+1:]...)
						break
					}
				}
			}
			l.grant(time.Now())
			l.mu.Unlock()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// grant preserves FIFO order. Bounded reader quanta prevent an existing large
// stream from repeatedly stealing refill tokens ahead of an urgent small one.
func (l *Limiter) grant(now time.Time) {
	l.tokens = min(float64(l.burst), l.tokens+now.Sub(l.updated).Seconds()*l.rate)
	l.updated = now
	for len(l.waiters) > 0 && l.tokens >= float64(l.waiters[0].bytes) {
		w := l.waiters[0]
		l.waiters = l.waiters[1:]
		l.tokens -= float64(w.bytes)
		w.granted = true
		saturatedAdd(&l.chargedBytes, uint64(w.bytes))
		if w.waited {
			saturatedAdd(&l.waitedRequests, 1)
			saturatedAdd(&l.waitNanoseconds, uint64(max(time.Duration(0), now.Sub(w.enqueued))))
		}
		close(w.ready)
	}
}

func (l *Limiter) refund(n int) {
	if l == nil || n <= 0 {
		return
	}
	l.mu.Lock()
	saturatedAdd(&l.refundedBytes, uint64(n))
	if l.rate > 0 {
		l.tokens = min(float64(l.burst), l.tokens+float64(n))
		l.grant(time.Now())
	}
	l.mu.Unlock()
}

// WaitN handles requests larger than the burst and does not reserve future
// tokens. Stream callers should use Reader to charge only bytes actually read.
func (l *Limiter) WaitN(ctx context.Context, n int) error {
	if n < 0 {
		return errors.New("negative byte request")
	}
	for n > 0 {
		part := n
		if l != nil && l.rate > 0 && part > l.quantum() {
			part = l.quantum()
		}
		if err := l.take(ctx, part); err != nil {
			return err
		}
		n -= part
	}
	return ctx.Err()
}

func (l *Limiter) Reader(ctx context.Context, r io.Reader) io.Reader {
	return CombinedReader(ctx, r, l)
}

func CombinedReader(ctx context.Context, r io.Reader, limiters ...*Limiter) io.Reader {
	return &limitedReader{ctx: ctx, reader: r, limiters: limiters}
}

type limitedReader struct {
	ctx      context.Context
	reader   io.Reader
	limiters []*Limiter
}

func (l *Limiter) quantum() int {
	return int(min(float64(l.burst), max(1.0, min(4096.0, l.rate/25))))
}
func (r *limitedReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n := len(p)
	for _, l := range r.limiters {
		if l != nil && l.rate > 0 && n > l.quantum() {
			n = l.quantum()
		}
	}
	// Cap each reservation so a large io.Copy buffer cannot monopolize tokens.
	if n > 32<<10 {
		n = 32 << 10
	}
	// Read at most a bounded quantum before charging. Tiny jobs and EOF never
	// wait for the unused capacity of a caller's large buffer.
	actual, err := r.reader.Read(p[:n])
	if actual == 0 {
		return actual, err
	}
	for i, l := range r.limiters {
		if limitErr := l.take(r.ctx, actual); limitErr != nil {
			for _, prior := range r.limiters[:i] {
				prior.refund(actual)
			}
			return 0, limitErr
		}
	}
	return actual, err
}
