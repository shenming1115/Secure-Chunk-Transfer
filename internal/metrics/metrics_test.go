package metrics

import (
	"math"
	"testing"
	"time"
)

func TestThroughputMbps(t *testing.T) {
	if got := ThroughputMbps(1_000_000, time.Second); got != 8 {
		t.Fatalf("throughput=%v, want 8", got)
	}
}

func TestRatioHandlesZeroAndNormalValues(t *testing.T) {
	if got := Ratio(2, 8); got != 0.25 {
		t.Fatalf("ratio=%v, want 0.25", got)
	}
	if got := Ratio(1, 0); got != 0 {
		t.Fatalf("zero denominator ratio=%v", got)
	}
}

func TestSummarize(t *testing.T) {
	got := Summarize([]float64{4, 1, 3, 2})
	if got.Count != 4 || got.Median != 2.5 || got.InterquartileLow != 1.75 || got.InterquartileHigh != 3.25 {
		t.Fatalf("summary=%+v", got)
	}
	if math.Abs(got.Mean-2.5) > 1e-9 {
		t.Fatalf("mean=%v", got.Mean)
	}
}
