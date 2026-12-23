package batch

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/receiver"
)

type BatchAttestation struct {
	Version       int            `json:"version"`
	BatchID       string         `json:"batch_id"`
	PlanDigest    string         `json:"plan_digest"`
	ReceiverID    string         `json:"receiver_id"`
	ReceiverKeyID string         `json:"receiver_key_id"`
	CreatedAt     time.Time      `json:"created_at"`
	ExpiresAt     time.Time      `json:"expires_at"`
	Challenge     string         `json:"challenge"`
	Files         []AttestedFile `json:"files"`
	Signature     string         `json:"signature"`
}
type AttestedFile struct {
	Entry          Entry                  `json:"entry"`
	Committed      bool                   `json:"committed"`
	Disposition    string                 `json:"disposition"`
	ReceiverStatus receiver.SessionStatus `json:"receiver_status"`
}
type attestationRequest struct {
	BatchID     string    `json:"batch_id"`
	PlanDigest  string    `json:"plan_digest"`
	Challenge   string    `json:"challenge"`
	RequestedAt time.Time `json:"requested_at"`
	MAC         string    `json:"mac"`
}
type AttestationSource struct {
	Manifest *manifest.Manifest
	Status   func() (receiver.SessionStatus, bool)
	Reused   bool
}

// NewAttestationHandler signs only its own loaded plan, Store state and freshly
// read destination bytes. The requester supplies a challenge, never file claims.
func NewAttestationHandler(p *Plan, root string, sources map[string]AttestationSource, key []byte, o SecurityOptions) (http.Handler, error) {
	if p == nil || p.Version != SecureVersion {
		return nil, errors.New("Receiver identity attestation requires a signed secure plan")
	}
	if err := validatePlanSecurity(p, o); err != nil {
		return nil, err
	}
	if len(o.ReceiverSigningKey) != ed25519.PrivateKeySize || o.ReceiverEvidenceKeys == nil {
		return nil, errors.New("Receiver batch attestation requires independent evidence signing key and trusted public keyring")
	}
	public, err := o.ReceiverEvidenceKeys.PublicKey(p.Security.ReceiverID, p.Security.ReceiverEvidenceKeyID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if !o.ReceiverSigningKey.Public().(ed25519.PublicKey).Equal(public) {
		return nil, errors.New("Receiver signing key does not match signed destination identity")
	}
	if len(sources) != len(p.Entries) {
		return nil, errors.New("Receiver sources do not cover the exact signed batch")
	}
	for _, e := range p.Entries {
		source, ok := sources[e.TaskID]
		if !ok || source.Manifest == nil || source.Status == nil || manifest.IdentityDigest(source.Manifest) != e.ManifestDigest || source.Manifest.SessionID != e.SessionID || source.Manifest.FileID != e.FileID || source.Manifest.FileVersion != e.FileVersion || source.Manifest.ManifestID != e.ManifestID || source.Manifest.TotalFileSize != e.Size || source.Manifest.TotalChunks != e.TotalChunks || source.Manifest.FinalFileHash != e.FinalHash {
			return nil, errors.New("Receiver attestation source differs from batch manifest")
		}
		if source.Reused && !p.Security.AllowIncrementalReuse {
			return nil, errors.New("signed batch forbids incremental reuse")
		}
		if err := validateManifestPolicy(p, e, source.Manifest); err != nil {
			return nil, err
		}
		if !transfercrypto.VerifyManifestSignature(key, manifest.AuthFields(source.Manifest), source.Manifest.ManifestSignature) {
			return nil, errors.New("Receiver attestation source manifest authentication failed")
		}
	}
	var mu sync.Mutex
	seen := map[string]time.Time{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req attestationRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			http.Error(w, "invalid attestation request", 400)
			return
		}
		var trailing any
		if decoder.Decode(&trailing) != io.EOF {
			http.Error(w, "trailing attestation request", 400)
			return
		}
		now := time.Now().UTC()
		if req.BatchID != p.BatchID || req.PlanDigest != p.Digest() || !validVerificationChallenge(req.Challenge) || !validMAC(req.MAC, attestationRequestMAC(req, key)) || req.RequestedAt.Before(now.Add(-time.Minute)) || req.RequestedAt.After(now.Add(30*time.Second)) {
			http.Error(w, "attestation authentication failed", 403)
			return
		}
		mu.Lock()
		for nonce, at := range seen {
			if at.Before(now.Add(-2 * time.Minute)) {
				delete(seen, nonce)
			}
		}
		_, replayed := seen[req.Challenge]
		full := len(seen) >= 10000
		if !replayed && !full {
			seen[req.Challenge] = now
		}
		mu.Unlock()
		if replayed || full {
			http.Error(w, "attestation challenge replay or capacity exceeded", 409)
			return
		}
		if !now.Before(p.ExpiresAt) {
			http.Error(w, "batch expired", 410)
			return
		}
		if _, err := o.ReceiverEvidenceKeys.PublicKey(p.Security.ReceiverID, p.Security.ReceiverEvidenceKeyID, now); err != nil {
			http.Error(w, "Receiver signing identity revoked or expired", 403)
			return
		}
		att := &BatchAttestation{Version: SecureVersion, BatchID: p.BatchID, PlanDigest: p.Digest(), ReceiverID: p.Security.ReceiverID, ReceiverKeyID: p.Security.ReceiverEvidenceKeyID, CreatedAt: now, ExpiresAt: p.ExpiresAt, Challenge: req.Challenge, Files: []AttestedFile{}}
		for _, e := range p.Entries {
			source := sources[e.TaskID]
			status, ok := source.Status()
			if !ok {
				http.Error(w, "missing Receiver session", 409)
				return
			}
			if err := ValidateFileStatusWithReuse(status, source.Manifest, key, true, source.Reused); err != nil {
				http.Error(w, "file has not durably committed", 409)
				return
			}
			matched, err := InspectIncrementalTarget(root, e)
			if err != nil || !matched {
				http.Error(w, "committed destination changed or cannot be verified", 409)
				return
			}
			disposition := VerificationTransferred
			if source.Reused {
				disposition = VerificationExistingReuse
			}
			if status.ExpiresAt.Before(att.ExpiresAt) {
				att.ExpiresAt = status.ExpiresAt
			}
			att.Files = append(att.Files, AttestedFile{Entry: e, Committed: true, Disposition: disposition, ReceiverStatus: status})
		}
		if !time.Now().UTC().Before(att.ExpiresAt) {
			http.Error(w, "verification expired while reading destination", 410)
			return
		}
		att.Signature = signObject("batch-receiver-attestation-v2", attestationSigningValue(att), o.ReceiverSigningKey)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(att)
	}), nil
}
func attestationRequestMAC(req attestationRequest, key []byte) string {
	req.MAC = ""
	return objectMAC("secure-transfer-batch-attestation-request-v2", req, key)
}
func attestationSigningValue(att *BatchAttestation) BatchAttestation {
	copy := *att
	copy.Signature = ""
	return copy
}
func FetchAttestation(ctx context.Context, client *http.Client, base string, p *Plan, key []byte, o SecurityOptions) (*BatchAttestation, error) {
	if p == nil {
		return nil, errors.New("missing batch plan")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if p.Version == Version {
		return nil, nil
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	challenge := hex.EncodeToString(nonce)
	body := attestationRequest{BatchID: p.BatchID, PlanDigest: p.Digest(), Challenge: challenge, RequestedAt: time.Now().UTC()}
	body.MAC = attestationRequestMAC(body, key)
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/batch/attestation", strings.NewReader(string(data)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Receiver batch attestation HTTP %d", resp.StatusCode)
	}
	var att BatchAttestation
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 32<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&att); err != nil {
		return nil, err
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return nil, errors.New("trailing Receiver attestation JSON")
	}
	if err := VerifyBatchAttestation(p, &att, key, o, challenge, time.Now().UTC()); err != nil {
		return nil, err
	}
	return &att, nil
}

// A nonempty challenge is a live fetch and must be fresh. Offline historical
// verification passes an empty challenge, while still checking signed validity.
func VerifyBatchAttestation(p *Plan, att *BatchAttestation, key []byte, o SecurityOptions, challenge string, now time.Time) error {

	if o.ReceiverEvidenceKeys == nil {
		return errors.New("Receiver attestation requires an independent trusted Receiver evidence keyring")
	}
	if p == nil || p.Version != SecureVersion || p.Security == nil || att == nil || att.Version != SecureVersion || att.BatchID != p.BatchID || att.PlanDigest != p.Digest() || att.ReceiverID != p.Security.ReceiverID || att.ReceiverKeyID != p.Security.ReceiverEvidenceKeyID || len(att.Files) != len(p.Entries) || !validVerificationChallenge(att.Challenge) {
		return errors.New("Receiver batch attestation identity or coverage mismatch")
	}
	if att.CreatedAt.IsZero() || att.ExpiresAt.IsZero() || !att.ExpiresAt.After(att.CreatedAt) || att.CreatedAt.Before(p.CreatedAt) || att.ExpiresAt.After(p.ExpiresAt) {
		return errors.New("Receiver batch attestation validity mismatch")
	}
	if err := validatePolicy(p.Security); err != nil {
		return err
	}
	if challenge != "" && (att.Challenge != challenge || att.CreatedAt.Before(now.Add(-time.Minute)) || att.CreatedAt.After(now.Add(30*time.Second)) || !now.Before(att.ExpiresAt)) {
		return errors.New("Receiver attestation challenge is stale or mismatched")
	}
	public, err := o.ReceiverEvidenceKeys.PublicKey(att.ReceiverID, att.ReceiverKeyID, att.CreatedAt)
	if err != nil {
		return err
	}
	if challenge != "" {
		if err := o.ReceiverEvidenceKeys.CurrentlyAuthorized(att.ReceiverID, att.ReceiverKeyID, now); err != nil {
			return err
		}
	}
	if !verifyObject("batch-receiver-attestation-v2", attestationSigningValue(att), att.Signature, public) {
		return errors.New("Receiver batch Ed25519 signature invalid")
	}
	for i, file := range att.Files {
		e := p.Entries[i]
		if file.Entry != e || !file.Committed || (file.Disposition != VerificationTransferred && file.Disposition != VerificationExistingReuse) {
			return errors.New("Receiver attestation substituted, omitted or reordered a file")
		}
		if file.Disposition == VerificationExistingReuse && !p.Security.AllowIncrementalReuse {
			return errors.New("Receiver reuse contradicts signed batch policy")
		}
		s := file.ReceiverStatus
		if s.Version < 2 || s.Version > 5 || (e.ManifestVersion >= 3 && s.Version < 3) || s.ManifestDigest != e.ManifestDigest || s.SessionID != e.SessionID || s.ExpectedFinalFileHash != e.FinalHash || s.ActualFinalFileHash != e.FinalHash || !s.FinalFileVerified || s.Lifecycle != "completed" || s.TotalChunks != e.TotalChunks || s.CompletedChunks != e.TotalChunks || !transfercrypto.VerifyStatusSignature(key, s.AuthFields(), s.Signature) {
			return errors.New("Receiver attestation contains incomplete or unauthenticated file result")
		}
		if err := validIndices(VerifiedForRecovery(s), s.TotalChunks); err != nil {
			return err
		}
		if err := validIndices(s.VerifiedChunks, s.TotalChunks); err != nil {
			return err
		}
		if len(VerifiedForRecovery(s)) != s.TotalChunks {
			return errors.New("Receiver attestation contains incomplete satisfied bitmap")
		}
		if e.StorageProfile == manifest.StorageProfileErasureCoded {
			width := p.Security.DataShards + p.Security.ParityShards
			groups := (e.TotalChunks + width - 1) / width
			if s.Version < 4 || len(s.ErasureGroups) != groups {
				return errors.New("attested erasure group coverage mismatch")
			}
			counts := map[int]int{}
			for _, index := range s.VerifiedChunks {
				counts[index/width]++
			}
			seen := map[int]bool{}
			for _, g := range s.ErasureGroups {
				if g.GroupID < 0 || g.GroupID >= groups || seen[g.GroupID] || !g.Reconstructed || g.RequiredShards != p.Security.DataShards || g.TotalShards != width || g.VerifiedShards != counts[g.GroupID] {
					return errors.New("attested erasure group counts contradict uploaded shard bitmap")
				}
				seen[g.GroupID] = true
			}
		} else {
			if len(s.VerifiedChunks) != e.TotalChunks {
				return errors.New("attested replicated content bitmap incomplete")
			}
		}
	}
	return nil
}
