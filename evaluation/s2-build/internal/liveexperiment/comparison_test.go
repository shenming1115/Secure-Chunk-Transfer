package liveexperiment

import (
	"github.com/capstone/secure-transfer/internal/scheduler"
	"path/filepath"
	"testing"
)

// These three fields are the declared evidence-admissibility treatment. No
// scoring weights, thresholds, windows, recovery or network settings are masked.
func comparisonConfigDigest(c scheduler.Config) string {
	c.PolicyVersion = "declared-policy-treatment"
	c.RequireProvenance = false
	c.EvidenceDestination = ""
	return c.Digest()
}

func TestComparisonDigestMasksOnlyDeclaredTreatment(t *testing.T) {
	a, e := scheduler.LoadConfig(filepath.Join("..", "..", "config", "scheduler.repeat3-candidate.json"))
	must(t, e)
	b, e := scheduler.LoadConfig(filepath.Join("..", "..", "config", "scheduler.provenance-v2.json"))
	must(t, e)
	if comparisonConfigDigest(a) != comparisonConfigDigest(b) {
		t.Fatal("undeclared configuration difference")
	}
	c := b
	c.EvidenceWindowSize++
	if comparisonConfigDigest(c) == comparisonConfigDigest(b) {
		t.Fatal("comparison masked evidence-window drift")
	}
	c = b
	c.AuthenticatedRepeatMinFailures++
	if comparisonConfigDigest(c) == comparisonConfigDigest(b) {
		t.Fatal("comparison masked threshold drift")
	}
}
