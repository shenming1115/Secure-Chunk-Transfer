package metrics

import (
	"math"
	"sort"
)

type ConfidenceInterval struct {
	Low  float64 `json:"low"`
	High float64 `json:"high"`
}

func Confidence95(values []float64) ConfidenceInterval {
	d := Summarize(values)
	if d.Count == 0 {
		return ConfidenceInterval{}
	}
	margin := 1.96 * d.StandardDeviation / math.Sqrt(float64(d.Count))
	return ConfidenceInterval{Low: d.Mean - margin, High: d.Mean + margin}
}

type Comparison struct {
	CountA            int     `json:"count_a"`
	CountB            int     `json:"count_b"`
	MannWhitneyU      float64 `json:"mann_whitney_u"`
	ApproximatePValue float64 `json:"approximate_p_value"`
	CliffsDelta       float64 `json:"cliffs_delta"`
}

func CompareSamples(a, b []float64) Comparison {
	comparison := Comparison{CountA: len(a), CountB: len(b)}
	if len(a) == 0 || len(b) == 0 {
		return comparison
	}
	var greater, lower, equal float64
	for _, av := range a {
		for _, bv := range b {
			if av > bv {
				greater++
			} else if av < bv {
				lower++
			} else {
				equal++
			}
		}
	}
	comparison.CliffsDelta = (greater - lower) / float64(len(a)*len(b))
	comparison.MannWhitneyU = lower + equal/2
	mean := float64(len(a)*len(b)) / 2
	sd := math.Sqrt(float64(len(a)*len(b)*(len(a)+len(b)+1)) / 12)
	if sd > 0 {
		z := math.Abs(comparison.MannWhitneyU-mean) / sd
		comparison.ApproximatePValue = math.Erfc(z / math.Sqrt2)
	}
	return comparison
}

func JainFairness(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	var sum, squares float64
	for _, value := range values {
		sum += value
		squares += value * value
	}
	if squares == 0 {
		return 0
	}
	return sum * sum / (float64(len(values)) * squares)
}

func SortedCopy(values []float64) []float64 {
	result := append([]float64(nil), values...)
	sort.Float64s(result)
	return result
}
