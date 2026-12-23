package evaluation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/capstone/secure-transfer/internal/metrics"
)

var requiredMetrics = []string{
	"transfer_completion_time", "verified_throughput", "successful_final_reconstruction_rate",
	"cryptographic_verification_time", "coordination_scheduling_time", "retransmitted_or_reassigned_bytes",
	"duplicate_verified_downloads", "fault_to_deprioritisation_time", "fault_to_quarantine_time",
	"selective_reassignment_success_rate", "assignments_to_quarantined_or_revoked_agents",
	"suspicious_agent_precision", "suspicious_agent_recall", "suspicious_agent_false_positive_rate",
	"restart_resume_recovery_time", "resume_bytes_avoided", "erasure_reconstruction_success",
	"erasure_reconstruction_failure", "verified_erasure_shards_used", "degraded_diversity_events",
}

func ValidateBundle(path string) (ResultBundle, []string) {
	var b ResultBundle
	data, err := os.ReadFile(path)
	if err != nil {
		return b, []string{err.Error()}
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&b); err != nil {
		return b, []string{"unparseable result bundle: " + err.Error()}
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return b, []string{"result bundle must contain exactly one JSON value"}
	}
	var problems []string
	if b.SchemaVersion != ResultSchemaV1 {
		problems = append(problems, "unsupported schema_version")
	}
	if b.EvidenceClass != EvidenceClass {
		problems = append(problems, "incorrect evidence_class")
	}
	if b.RunID == "" || b.ScenarioID == "" || b.ScenarioFamily == "" || b.ScenarioDescription == "" || b.Seed == 0 {
		problems = append(problems, "run/scenario/family/seed metadata is incomplete")
	}
	if !supportedModes[b.Mode] {
		problems = append(problems, "unsupported mode")
	}
	if (b.Mode == "dual-trust-adaptive-prediction") != b.PredictionEnabled {
		problems = append(problems, "prediction flag inconsistent with mode")
	}
	if b.StartedAt.IsZero() || b.EndedAt.IsZero() || b.EndedAt.Before(b.StartedAt) {
		problems = append(problems, "invalid start/end timestamps")
	}
	if b.InputSizeBytes <= 0 || len(b.InputSHA256) != 64 {
		problems = append(problems, "input digest/size missing")
	}
	wantDigest := digestJSON(b.FixedConfiguration)
	if b.ConfigurationDigest == "" || b.ConfigurationDigest != wantDigest {
		problems = append(problems, "normalized configuration digest mismatch")
	}
	for _, name := range requiredMetrics {
		m, ok := b.Metrics[name]
		if !ok {
			problems = append(problems, "missing metric "+name)
			continue
		}
		if m.Derivation == "" {
			problems = append(problems, name+": derivation required")
		}
		switch m.Applicability {
		case "measured":
			if m.Value == nil || m.Unit == "" {
				problems = append(problems, name+": measured metric requires value and unit")
			}
		case "not_applicable":
			if m.Value != nil || m.Reason == "" {
				problems = append(problems, name+": N/A metric requires reason and no value")
			}
		default:
			problems = append(problems, name+": invalid applicability")
		}
	}
	if b.Validity.Status != "valid" && b.Validity.Status != "invalid" && b.Validity.Status != "incomplete" {
		problems = append(problems, "invalid validity status")
	}
	if b.Validity.Status == "valid" && (!b.Validity.EventChainValid || !b.Validity.AuditMACValid || !b.Validity.FinalHashVerified || len(b.Validity.Errors) > 0) {
		problems = append(problems, "valid status contradicts validity fields")
	}
	base := filepath.Dir(path)
	seen := map[string]bool{}
	for _, artifact := range b.Artifacts {
		clean := filepath.Clean(filepath.FromSlash(artifact.Path))
		if artifact.Path == "" || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			problems = append(problems, "unsafe artifact path")
			continue
		}
		if seen[artifact.Path] {
			problems = append(problems, "duplicate artifact path "+artifact.Path)
			continue
		}
		seen[artifact.Path] = true
		digest, size, err := digestFile(filepath.Join(base, clean))
		if err != nil {
			problems = append(problems, artifact.Path+": "+err.Error())
			continue
		}
		if digest != artifact.SHA256 || size != artifact.SizeBytes {
			problems = append(problems, artifact.Path+": digest or size mismatch")
		}
		if !artifact.ImmutableAfterRun {
			problems = append(problems, artifact.Path+": immutable_after_run must be true")
		}
	}
	for _, required := range []string{"raw/events.jsonl", "raw/analysis.json", "raw/result.json", "raw/experiment-profile.json"} {
		if !seen[required] {
			problems = append(problems, "required artifact missing: "+required)
		}
	}
	if chainOK, macPresent, err := verifyEventEvidence(filepath.Join(base, "raw", "events.jsonl")); err != nil {
		problems = append(problems, "raw/events.jsonl: "+err.Error())
	} else {
		if !chainOK {
			problems = append(problems, "raw event hash chain is invalid")
		}
		if !macPresent {
			problems = append(problems, "raw events do not all contain audit MACs")
		}
	}
	sort.Strings(problems)
	return b, problems
}

func verifyEventEvidence(path string) (bool, bool, error) {
	events, err := readEvents(path)
	if err != nil {
		return false, false, err
	}
	expected := ""
	macPresent := true
	for _, event := range events {
		if event.Event.PreviousHash != expected || event.Event.EventHash == "" || event.Event.EventHash != metrics.ComputeEventHash(event.Event) {
			return false, macPresent, nil
		}
		if event.Event.AuditMAC == "" {
			macPresent = false
		}
		expected = event.Event.EventHash
	}
	return true, macPresent, nil
}

func digestJSON(value any) string {
	data, _ := json.Marshal(value)
	var normalized any
	if json.Unmarshal(data, &normalized) == nil {
		data, _ = json.Marshal(normalized)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type EvidenceClassCount struct {
	IntegrityOnly                    int `json:"integrity_checked_authentication_not_reverified"`
	ValidFullyVerifiable             int `json:"valid_fully_verifiable"`
	LegacyIncompleteValidityMetadata int `json:"legacy_incomplete_validity_metadata"`
	UnreadableUnparseable            int `json:"unreadable_unparseable"`
	InvalidTampered                  int `json:"invalid_tampered"`
}

type EvidenceRecord struct {
	Path           string   `json:"path"`
	Classification string   `json:"classification"`
	Reasons        []string `json:"reasons,omitempty"`
}

type EvidenceScan struct {
	SchemaVersion string             `json:"schema_version"`
	Root          string             `json:"root"`
	Counts        EvidenceClassCount `json:"counts"`
	Records       []EvidenceRecord   `json:"records"`
}

func ScanEvidence(root string) (EvidenceScan, error) {
	report := EvidenceScan{SchemaVersion: "cp2-evidence-scan/v1", Root: root}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			report.Counts.UnreadableUnparseable++
			report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "unreadable_unparseable", Reasons: []string{walkErr.Error()}})
			return nil
		}
		if entry.IsDir() || (entry.Name() != "result-bundle.json" && entry.Name() != "result.json") {
			return nil
		}
		if entry.Name() == "result.json" && filepath.Base(filepath.Dir(path)) == "raw" {
			if _, err := os.Stat(filepath.Join(filepath.Dir(filepath.Dir(path)), "result-bundle.json")); err == nil {
				return nil // referenced raw artefact, already covered by its parent bundle
			}
		}
		if entry.Name() == "result-bundle.json" {
			bundle, problems := ValidateBundle(path)
			if len(problems) == 0 && bundle.Validity.Status == "valid" {
				report.Counts.IntegrityOnly++
				report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "integrity_checked_authentication_not_reverified", Reasons: []string{"Artifact digests and event chain checked; audit MAC authentication has not been reverified with a key."}})
			} else if bundle.Validity.Status == "incomplete" && !containsIntegrityFailure(problems) {
				if len(problems) == 0 {
					problems = append(problems, "bundle validity status is incomplete")
				}
				report.Counts.LegacyIncompleteValidityMetadata++
				report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "legacy_incomplete_validity_metadata", Reasons: problems})
			} else {
				if len(problems) == 0 {
					problems = append(problems, "bundle validity status is "+bundle.Validity.Status)
				}
				report.Counts.InvalidTampered++
				report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "invalid_tampered", Reasons: problems})
			}
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			report.Counts.UnreadableUnparseable++
			report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "unreadable_unparseable", Reasons: []string{err.Error()}})
			return nil
		}
		data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
		var object map[string]any
		if err := json.Unmarshal(data, &object); err != nil {
			report.Counts.UnreadableUnparseable++
			report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "unreadable_unparseable", Reasons: []string{err.Error()}})
			return nil
		}
		report.Counts.LegacyIncompleteValidityMetadata++
		report.Records = append(report.Records, EvidenceRecord{Path: path, Classification: "legacy_incomplete_validity_metadata", Reasons: []string{"legacy result lacks cp2-controlled-result/v1 artifact digests and complete validity metadata"}})
		return nil
	})
	sort.Slice(report.Records, func(i, j int) bool { return report.Records[i].Path < report.Records[j].Path })
	return report, err
}

func containsIntegrityFailure(problems []string) bool {
	for _, problem := range problems {
		lower := strings.ToLower(problem)
		if strings.Contains(lower, "digest or size mismatch") || strings.Contains(lower, "hash chain is invalid") || strings.Contains(lower, "audit mac") {
			return true
		}
	}
	return false
}

func WriteJSON(path string, value any) error {
	if path == "" {
		return errors.New("output path required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return fmt.Errorf("write JSON: %w", err)
	}
	return nil
}
