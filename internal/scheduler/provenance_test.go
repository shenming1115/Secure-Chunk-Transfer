package scheduler

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func TestProvenanceVersionAndLegacyCheckpointShape(t *testing.T) {
	s := adaptiveState(1)
	if err := s.SetPolicy(PolicyDualTrustProvenance); err == nil {
		t.Fatal("unversioned policy accepted")
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("LastResultProvenance")) || bytes.Contains(encoded, []byte("UnattributedResults")) || bytes.Contains(encoded, []byte("EvidenceKeyring")) {
		t.Fatal("legacy checkpoint canonical JSON changed")
	}
}

func TestProvenanceReproducesHistoricalUnauthenticatedPenalty(t *testing.T) {
	m := testSchedulerManifest()
	now := time.Now()
	old := adaptiveState(m.TotalChunks)
	old.RegisterAgent("victim", "ready", now)
	old.MarkPublishedTo(0, "victim", now)
	r := completedResult(m, 0, 1, "victim")
	r.Receipt.Signature = "forged"
	before := old.Agents["victim"].SecurityTrust
	if old.ApplyVerifiedResult(r, m, []byte(schedulerTestSecret), now) == nil || old.Agents["victim"].SecurityTrust >= before {
		t.Fatal("historical defect not reproduced")
	}
	t.Logf("historical unsigned forged receipt reduced victim SecurityTrust: %g -> %g", before, old.Agents["victim"].SecurityTrust)
	cfg := DefaultConfig()
	cfg.PolicyVersion = "dual-trust-v4-provenance1"
	cfg.EnableAuthenticatedRepeatGate = true
	corrected := NewStateWithConfig(m.TotalChunks, 3, time.Second, cfg)
	if err := corrected.SetPolicy(PolicyDualTrustProvenance); err != nil {
		t.Fatal(err)
	}
	corrected.RegisterAgent("victim", "ready", now)
	corrected.MarkPublishedTo(0, "victim", now)
	corrected.recordSecurityEvidence("victim", "hash_mismatch", 1, 1, corrected.Chunks[0], now)
	if corrected.ApplyVerifiedResult(r, m, []byte(schedulerTestSecret), now) == nil || corrected.Agents["victim"].SecurityTrust != before || corrected.Agents["victim"].Quarantined {
		t.Fatal("fail-closed provenance guard failed")
	}
}
