package qos

import (
	"errors"
	"math"
	"time"
)

// LeaseBudget adds a conservative payload budget to the existing transport
// timeout. Admission/queue waiting happens before the caller starts this lease.
// A global cap is shared by at most concurrency active chunks. A task cap may
// use a smaller concurrency argument when only one task is considered.
func LeaseBudget(base time.Duration, bytes, globalRate, taskRate int64, concurrency int) (time.Duration, error) {
	if base <= 0 || bytes < 0 || globalRate < 0 || taskRate < 0 || concurrency <= 0 {
		return 0, errors.New("invalid lease budget arguments")
	}
	rate := globalRate
	if taskRate > 0 && (rate == 0 || taskRate < rate) {
		rate = taskRate
	}
	if rate == 0 || bytes == 0 {
		return base, nil
	}
	seconds := float64(bytes) / float64(rate) * float64(concurrency)
	ns := math.Ceil(seconds * float64(time.Second))
	if ns >= float64(math.MaxInt64-int64(base)) {
		return 0, errors.New("rate-limited lease budget overflows duration")
	}
	return base + time.Duration(ns), nil
}
