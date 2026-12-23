package metrics

import (
	"math"
	"sort"
	"time"
)

type Distribution struct {
	Count             int     `json:"count"`
	Median            float64 `json:"median"`
	InterquartileLow  float64 `json:"interquartile_low"`
	InterquartileHigh float64 `json:"interquartile_high"`
	Mean              float64 `json:"mean"`
	StandardDeviation float64 `json:"standard_deviation"`
}

func ThroughputMbps(acceptedBytes int64, elapsed time.Duration) float64 {
	if acceptedBytes <= 0 || elapsed <= 0 {
		return 0
	}
	return float64(acceptedBytes*8) / elapsed.Seconds() / 1_000_000
}

func Ratio(numerator, denominator int64) float64 {
	if denominator <= 0 || numerator <= 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func Summarize(values []float64) Distribution {
	if len(values) == 0 {
		return Distribution{}
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	var sum float64
	for _, value := range sorted {
		sum += value
	}
	mean := sum / float64(len(sorted))
	var squared float64
	for _, value := range sorted {
		delta := value - mean
		squared += delta * delta
	}
	return Distribution{
		Count:             len(sorted),
		Median:            percentile(sorted, 0.50),
		InterquartileLow:  percentile(sorted, 0.25),
		InterquartileHigh: percentile(sorted, 0.75),
		Mean:              mean,
		StandardDeviation: math.Sqrt(squared / float64(len(sorted))),
	}
}

func percentile(sorted []float64, fraction float64) float64 {
	if len(sorted) == 1 {
		return sorted[0]
	}
	position := fraction * float64(len(sorted)-1)
	lower := int(math.Floor(position))
	upper := int(math.Ceil(position))
	if lower == upper {
		return sorted[lower]
	}
	weight := position - float64(lower)
	return sorted[lower]*(1-weight) + sorted[upper]*weight
}
