package transferctl

// Public replay export is an offline observation operation. It authenticates
// the original evidence with the existing SessionModel, then signs a strictly
// reduced public projection. It never changes execution or trust evidence.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
)

const PublicReplayEventDomain = "capstone-public-event-v1\n"
const PublicReplaySignatureAlgorithm = "ECDSA_P256_SHA256"

type PublicReplayFile struct {
	SizeBytes   int64  `json:"size_bytes"`
	TotalChunks int    `json:"total_chunks"`
	BLAKE3      string `json:"blake3"`
}

type PublicReplayClaims struct {
	Schema            string           `json:"schema"`
	Algorithm         string           `json:"algorithm"`
	OriginalChain     string           `json:"original_chain"`
	OriginalMAC       string           `json:"original_mac"`
	EventCount        int              `json:"event_count"`
	FirstHash         string           `json:"first_hash"`
	LastHash          string           `json:"last_hash"`
	VerifiedAt        time.Time        `json:"verified_at"`
	DerivedFirstHash  string           `json:"derived_first_hash"`
	DerivedLastHash   string           `json:"derived_last_hash"`
	DerivedEventCount int              `json:"derived_event_count"`
	SnapshotSHA256    string           `json:"snapshot_sha256"`
	File              PublicReplayFile `json:"file"`
	Provenance        string           `json:"provenance"`
}

// Statement is signed verbatim as UTF-8, avoiding cross-language JSON number
// canonicalization. PublicKey is self-supplied, not an independent trust anchor.
type PublicReplayAttestation struct {
	Schema    string `json:"schema"`
	Algorithm string `json:"algorithm"`
	Statement string `json:"statement"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type PublicReplayEvent struct {
	Sequence     int    `json:"sequence"`
	PreviousHash string `json:"previous_hash"`
	Payload      string `json:"payload"`
	EventHash    string `json:"event_hash"`
}

type PublicReplayBundle struct {
	Snapshot    []byte
	Events      []byte
	Attestation []byte
}

func publicReplayDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func publicReplayCodes(text string) map[string]bool {
	values := map[string]bool{"": true}
	for _, item := range strings.Fields(text) {
		values[item] = true
	}
	return values
}

// These are public protocol/observation codes, not a free-text sanitizer. A new
// private hostname or error string cannot become public merely by being short.
var publicReplayStates = publicReplayCodes(`active paused verified failed healthy deprioritized quarantined quarantine probation pending completed rejected stale timeout timed_out assigned unknown ready resumed stopped unavailable expired not_recorded`)
var publicReplayTypes = publicReplayCodes(`multi_receiver_session assignment result timeout unrouted_result agent_state_transition quarantine agent_trust_snapshot receiver_lane_final receiver_lane_paused receiver_lane_resumed multi_receiver_final shared_network_degraded fault_started fault_completed agent_identity_rejection capability_rejection scheduler_wait heartbeat session_started session_final agent_registered`)
var publicReplayReasons = publicReplayCodes(`unknown not_recorded timeout hash_mismatch write_failed receiver_unreachable chunks_exhausted_attempts runtime_invariant_failed healthy_registered healthy_available healthy_preferred adaptive_security_evidence_threshold adaptive_operational_evidence_threshold adaptive_security_recovery adaptive_operational_recovery adaptive_probation_complete lease_expired lease_timeout late_result late_result_rejected stale stale_assignment stale_result stale_attempt stale_lease attempt_expired invalid_receipt invalid_receipt_signature invalid_signature invalid_mac invalid_hash no_eligible_agent no_agents no_eligible_agents receiver_probe_failed receiver_paused receiver_recovered receiver_verified final_verified verified complete completed all_chunks_completed max_attempts_exhausted agent_unavailable agent_quarantined agent_deprioritized final_status_unavailable final_hash_mismatch unavailable temporary_limit unsupported agent_identity_unknown operator_fault_receipt network_timeout upload_failed request_failed shared_network_degraded session_finalized attempts_exhausted`)
var publicReplaySources = publicReplayCodes(`events checkpoint assignment_decision decision_candidate state_transition trust_snapshot public_export`)

func publicReplayReason(value string) string {
	if publicReplayReasons[value] {
		return value
	}
	for _, prefix := range []string{"security_evidence:", "operational_evidence:", "security_failure_during_probation:"} {
		if strings.HasPrefix(value, prefix) && publicReplayReasons[strings.TrimPrefix(value, prefix)] {
			return value
		}
	}
	return "not_recorded"
}

func publicReplayState(value string) string {
	if publicReplayStates[value] {
		return value
	}
	return "not_recorded"
}

func publicReplayAliases(ids []string, prefix string, maximum int) (map[string]string, error) {
	if len(ids) == 0 || len(ids) > maximum {
		return nil, errors.New("public_replay_identity_count")
	}
	sort.Strings(ids)
	out := map[string]string{"": ""}
	for index, id := range ids {
		if id == "" || out[id] != "" {
			return nil, errors.New("public_replay_duplicate_identity")
		}
		out[id] = fmt.Sprintf("%s%d", prefix, index+1)
	}
	return out, nil
}

func publicReplayProjection(source SessionSnapshot) (SessionSnapshot, error) {
	// Deep clone before reducing; no caller's observation is modified.
	data, err := json.Marshal(source)
	if err != nil {
		return SessionSnapshot{}, errors.New("public_replay_projection_unavailable")
	}
	var out SessionSnapshot
	if json.Unmarshal(data, &out) != nil {
		return SessionSnapshot{}, errors.New("public_replay_projection_unavailable")
	}
	lanes, agents := []string{}, []string{}
	for _, lane := range out.Lanes {
		lanes = append(lanes, lane.ID)
	}
	for _, agent := range out.Agents {
		agents = append(agents, agent.ID)
	}
	laneIDs, err := publicReplayAliases(lanes, "r", 3)
	if err != nil || len(lanes) != 3 {
		return SessionSnapshot{}, errors.New("public_replay_requires_three_lanes")
	}
	agentIDs, err := publicReplayAliases(agents, "a", 4)
	if err != nil {
		return SessionSnapshot{}, err
	}
	identityMissing := false
	alias := func(id string, values map[string]string) string {
		if id != "" && values[id] == "" {
			identityMissing = true
		}
		return values[id]
	}
	event := func(value SessionEvent) SessionEvent {
		value.LaneID, value.AgentID = alias(value.LaneID, laneIDs), alias(value.AgentID, agentIDs)
		if !publicReplayTypes[value.Type] {
			value.Type = "event_not_recorded"
		}
		value.Status, value.Reason = publicReplayState(value.Status), publicReplayReason(value.Reason)
		return value
	}
	out.Mode, out.SessionID = "replay", "recorded-session"
	out.ObservedAt = out.EndedAt
	if out.ObservedAt.IsZero() {
		out.ObservedAt = out.StartedAt
	}
	out.Integrity.ChainStatus, out.Integrity.MACStatus = "derived_pending_browser_verification", "verified_at_export"
	for i := range out.Lanes {
		v := &out.Lanes[i]
		v.ID, v.OSDetail = alias(v.ID, laneIDs), ""
		if v.OS != "linux" && v.OS != "windows" {
			v.OS = "not_recorded"
		}
		v.State, v.Reason, v.Source = publicReplayState(v.State), publicReplayReason(v.Reason), "public_export"
		v.FinalHash = sessionDigest(v.FinalHash)
	}
	for i := range out.Events {
		out.Events[i] = event(out.Events[i])
	}
	for i := range out.Markers {
		out.Markers[i] = event(out.Markers[i])
	}
	for i := range out.Agents {
		v := &out.Agents[i]
		v.ID, v.State = alias(v.ID, agentIDs), publicReplayState(v.State)
		for j := range v.History {
			p := &v.History[j]
			p.State = publicReplayState(p.State)
			if !publicReplaySources[p.Source] {
				p.Source = "public_export"
			}
		}
		for j := range v.Transitions {
			v.Transitions[j] = event(v.Transitions[j])
		}
		evidence := map[string]int{}
		for code, count := range v.Evidence {
			if code == "failed" || code == "rejected" {
				evidence[code] += count
			} else {
				evidence[publicReplayReason(code)] += count
			}
		}
		v.Evidence = evidence
	}
	for i := range out.Timeline {
		v := &out.Timeline[i]
		v.LaneID = alias(v.LaneID, laneIDs)
		counts := map[string]int{}
		for code, count := range v.Counts {
			if prefix, reason, ok := strings.Cut(code, ":"); ok && (prefix == "rejected" || prefix == "failed") {
				counts[sessionResultCountCode(prefix, publicReplayReason(reason))] += count
			} else if publicReplayStates[code] || code == "unrouted" {
				counts[code] += count
			} else {
				counts["not_recorded"] += count
			}
		}
		v.Counts = counts
	}
	for i := range out.Attempts {
		v := &out.Attempts[i]
		v.LaneID, v.AgentID = alias(v.LaneID, laneIDs), alias(v.AgentID, agentIDs)
		v.Status, v.Reason = publicReplayState(v.Status), publicReplayReason(v.Reason)
	}
	// Diagnostic text is fixed by the existing rule implementation, then IDs
	// are reduced. No raw error descriptions enter a published bundle.
	out.Diagnostics = sessionDiagnose(out)
	out.DiagnosticRules = sessionDiagnosticRules()
	out.ReceiverStatus = nil
	out.Warnings = []string{"public_projection_derived_chain", "original_authentication_checked_at_export", "export_statement_is_self_signed_not_independent_identity"}
	if identityMissing {
		return SessionSnapshot{}, errors.New("public_replay_unresolved_identity")
	}
	return out, nil
}

// ExportPublicReplay requires the original complete event chain and every
// event MAC to verify. The returned bundle never contains an original event,
// manifest envelope, checkpoint, authentication value, path or machine name.
func ExportPublicReplay(ctx context.Context, options SessionOptions) (PublicReplayBundle, error) {
	if len(options.Secret) == 0 || options.ReplayDir == "" {
		return PublicReplayBundle{}, errors.New("public_replay_authenticated_source_required")
	}
	model, err := NewSessionModel(options)
	if err != nil {
		return PublicReplayBundle{}, errors.New("public_replay_source_unavailable")
	}
	defer model.Close()
	snapshot, err := model.Snapshot(ctx)
	if err != nil || snapshot.Integrity.ChainStatus != "verified" || snapshot.Integrity.MACStatus != "verified" || snapshot.Integrity.Truncated {
		return PublicReplayBundle{}, errors.New("public_replay_original_authentication_failed")
	}
	model.mu.Lock()
	count := len(model.events)
	first, last := "", ""
	if count > 0 {
		first, last = model.events[0].event.EventHash, model.events[count-1].event.EventHash
	}
	model.mu.Unlock()
	if count == 0 || count != snapshot.Integrity.Lines {
		return PublicReplayBundle{}, errors.New("public_replay_original_event_count_mismatch")
	}
	public, err := publicReplayProjection(snapshot)
	if err != nil {
		return PublicReplayBundle{}, err
	}
	var header struct {
		SessionID string `json:"session_id"`
		Size      int64  `json:"total_file_size"`
		Chunks    int    `json:"total_chunks"`
		Digest    string `json:"final_file_hash"`
	}
	// Real demo.prepare writes manifest.json; immutable public test fixtures
	// retain its complete authenticated bytes as manifest.public.json.
	manifestPath := filepath.Join(options.ReplayDir, "manifest.json")
	if _, err := os.Lstat(manifestPath); os.IsNotExist(err) {
		manifestPath = filepath.Join(options.ReplayDir, "manifest.public.json")
	}
	data, err := sessionReadPublic(manifestPath, maxReplayBytes)
	if err != nil || json.Unmarshal(data, &header) != nil || header.SessionID != model.rawSessionID() || header.Size < 1 || header.Size > 1<<53-1 || header.Chunks < 1 || header.Chunks > 1<<20 || sessionDigest(header.Digest) == "" {
		return PublicReplayBundle{}, errors.New("public_replay_file_header_unavailable")
	}
	var authenticated manifest.Manifest
	if json.Unmarshal(data, &authenticated) != nil || authenticated.DigestAlgorithm != "BLAKE3-256" ||
		!transfercrypto.VerifyManifestSignature(options.Secret, manifest.AuthFields(&authenticated), authenticated.ManifestSignature) {
		return PublicReplayBundle{}, errors.New("public_replay_original_manifest_authentication_failed")
	}
	publicPath := filepath.Join(options.ReplayDir, "manifest.public.json")
	if manifestPath != publicPath {
		if _, err := os.Lstat(publicPath); err == nil {
			publicBytes, err := sessionReadPublic(publicPath, maxReplayBytes)
			var publicHeader struct {
				SessionID string `json:"session_id"`
				Size      int64  `json:"total_file_size"`
				Chunks    int    `json:"total_chunks"`
				Digest    string `json:"final_file_hash"`
			}
			if err != nil || json.Unmarshal(publicBytes, &publicHeader) != nil || publicHeader != header {
				return PublicReplayBundle{}, errors.New("public_replay_manifest_headers_disagree")
			}
		} else if !os.IsNotExist(err) {
			return PublicReplayBundle{}, errors.New("public_replay_file_header_unavailable")
		}
	}
	for _, lane := range public.Lanes {
		if lane.Total != header.Chunks {
			return PublicReplayBundle{}, errors.New("public_replay_manifest_event_count_disagreement")
		}
	}
	snapshotBytes, err := json.Marshal(public)
	if err != nil {
		return PublicReplayBundle{}, errors.New("public_replay_projection_unavailable")
	}
	var events bytes.Buffer
	previous, derivedFirst := "", ""
	for i, value := range public.Events {
		if ctx.Err() != nil {
			return PublicReplayBundle{}, errors.New("public_replay_cancelled")
		}
		payload, err := json.Marshal(value)
		if err != nil {
			return PublicReplayBundle{}, errors.New("public_replay_event_unavailable")
		}
		next := publicReplayDigest([]byte(PublicReplayEventDomain + previous + "\n" + string(payload)))
		if i == 0 {
			derivedFirst = next
		}
		record := PublicReplayEvent{Sequence: i + 1, PreviousHash: previous, Payload: string(payload), EventHash: next}
		if json.NewEncoder(&events).Encode(record) != nil {
			return PublicReplayBundle{}, errors.New("public_replay_event_unavailable")
		}
		previous = next
	}
	claims := PublicReplayClaims{Schema: "capstone-replay-claims-v1", Algorithm: PublicReplaySignatureAlgorithm, OriginalChain: "verified", OriginalMAC: "verified_at_export", EventCount: count,
		FirstHash: first, LastHash: last, VerifiedAt: time.Now().UTC(), DerivedFirstHash: derivedFirst, DerivedLastHash: previous,
		DerivedEventCount: len(public.Events), SnapshotSHA256: publicReplayDigest(snapshotBytes),
		File:       PublicReplayFile{SizeBytes: header.Size, TotalChunks: header.Chunks, BLAKE3: header.Digest},
		Provenance: "self_signed_export_statement_not_independent_identity"}
	statement, err := json.Marshal(claims)
	if err != nil {
		return PublicReplayBundle{}, errors.New("public_replay_statement_unavailable")
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return PublicReplayBundle{}, errors.New("public_replay_statement_unavailable")
	}
	// This one-export key exists only in process memory. No private key file,
	// browser key or independent signer identity is created or implied.
	defer func() {
		clear(privateKey.D.Bits())
		privateKey.D.SetInt64(0)
	}()
	digest := sha256.Sum256(statement)
	r, s, err := ecdsa.Sign(rand.Reader, privateKey, digest[:])
	if err != nil {
		return PublicReplayBundle{}, errors.New("public_replay_statement_unavailable")
	}
	// WebCrypto ECDSA uses fixed-width IEEE P1363 r||s, not ASN.1 DER.
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	publicKey := elliptic.Marshal(elliptic.P256(), privateKey.PublicKey.X, privateKey.PublicKey.Y)
	attestation, err := json.Marshal(PublicReplayAttestation{Schema: "capstone-replay-attestation-v1", Algorithm: PublicReplaySignatureAlgorithm, Statement: string(statement),
		PublicKey: hex.EncodeToString(publicKey), Signature: hex.EncodeToString(signature)})
	if err != nil {
		return PublicReplayBundle{}, errors.New("public_replay_statement_unavailable")
	}
	return PublicReplayBundle{Snapshot: snapshotBytes, Events: events.Bytes(), Attestation: attestation}, nil
}

// WritePublicReplay never replaces an existing directory. On any failure it
// retains the incomplete new directory for the operator; nothing is deployed.
func WritePublicReplay(ctx context.Context, options SessionOptions, output string) error {
	bundle, err := ExportPublicReplay(ctx, options)
	if err != nil {
		return err
	}
	root, err := filepath.Abs(output)
	if err != nil || filepath.Base(root) == "." {
		return errors.New("public_replay_output_invalid")
	}
	for at := filepath.Dir(root); ; at = filepath.Dir(at) {
		info, err := os.Lstat(at)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("public_replay_output_parent_unavailable")
		}
		if filepath.Dir(at) == at {
			break
		}
	}
	if os.Mkdir(root, 0700) != nil {
		return errors.New("public_replay_output_already_exists_or_unavailable")
	}
	for _, item := range []struct {
		name string
		data []byte
	}{{"snapshot.json", bundle.Snapshot}, {"events.jsonl", bundle.Events}, {"export-attestation.json", bundle.Attestation}} {
		f, err := os.OpenFile(filepath.Join(root, item.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("public_replay_output_write_failed")
		}
		_, writeErr := f.Write(item.data)
		syncErr, closeErr := f.Sync(), f.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			return errors.New("public_replay_output_write_failed")
		}
	}
	return nil
}
