package metrics

import "testing"

func TestStudyStatistics(t *testing.T) {
	ci := Confidence95([]float64{10, 11, 12, 13, 14})
	if ci.Low >= 12 || ci.High <= 12 {
		t.Fatalf("CI does not contain mean: %+v", ci)
	}
	comparison := CompareSamples([]float64{1, 2, 3}, []float64{7, 8, 9})
	if comparison.CliffsDelta != -1 || comparison.ApproximatePValue <= 0 {
		t.Fatalf("comparison: %+v", comparison)
	}
	if fairness := JainFairness([]float64{10, 10, 10}); fairness != 1 {
		t.Fatalf("fairness=%f", fairness)
	}
}
