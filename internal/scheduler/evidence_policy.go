package scheduler

import (
	"errors"
	"github.com/capstone/secure-transfer/internal/evidence"
	"github.com/capstone/secure-transfer/internal/manifest"
)

// ValidateEvidencePath is used by startup AND the scheduler ingress. Config labels
// cannot turn legacy receipts into proven source evidence.
func (s *State) ValidateEvidencePath(m *manifest.Manifest, strict bool) error {
	if s.Config.RequireProvenance && s.Policy != PolicyDualTrustProvenanceV2 {
		return errors.New("provenance-required config contradicts selected legacy policy")
	}
	if !s.IsProvenancePolicy() {
		return nil
	}
	if !strict || s.EvidenceKeyring == nil {
		return errors.New("provenance policy requires strict Agent signatures and public keyring")
	}
	if m == nil || m.FormatVersion < 2 || m.FormatVersion > 4 || (s.Policy == PolicyDualTrustProvenance && m.FormatVersion != 2) {
		return errors.New("selected provenance policy does not support manifest version")
	}
	if s.Policy == PolicyDualTrustProvenanceV2 && (s.ReceiverEvidenceKeyring == nil || s.Config.EvidenceDestination == "" || !s.Config.RequireProvenance) {
		return errors.New("provenance-v2 requires Receiver evidence keyring and destination binding")
	}
	return nil
}

// Safe metadata only: no keys, URLs, signatures, capabilities or payloads.
func (s *State) EvidenceMetadata() map[string]any {
	mode := "legacy-attribution"
	receipt, claim := 0, 0
	build := "legacy-policy-on-" + evidence.BuildRevision
	if s.Policy == PolicyDualTrustProvenance {
		mode = "provenance-v1-v2-manifest-only"
		receipt = 3
		claim = 2
		build = ProvenanceBuildRevision
	}
	if s.Policy == PolicyDualTrustProvenanceV2 {
		mode = "provenance-enforced"
		receipt = 4
		claim = 3
		build = evidence.BuildRevision
	}
	metadata := map[string]any{"policy": s.Policy, "policy_version": s.Config.PolicyVersion, "config_digest": s.Config.Digest(), "evidence_mode": mode, "receipt_protocol": receipt, "content_claim_protocol": claim, "destination_id": s.Config.EvidenceDestination, "build_revision": build}
	if s.Policy == PolicyDualTrustProvenanceV2 {
		generation, digest := s.ReceiverEvidenceKeyring.Metadata()
		metadata["receiver_trust_generation"], metadata["receiver_trust_digest"] = generation, digest
	}
	return metadata
}
