package batch

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/zeebo/blake3"
)

const (
	VerificationTransferred   = "transferred"
	VerificationExistingReuse = "existing-reuse"
	VerificationNonceQuery    = "verification_nonce"
)

var ErrVerificationTargetMissing = errors.New("verification target was initially absent")

// FileVerificationProof describes current destination content. Existing reuse
// deliberately makes no claim about Agent delivery or encrypted transport.
// The batch MAC is separate from any independent Receiver evidence signature.
type FileVerificationProof struct {
	Version         int       `json:"version"`
	BatchID         string    `json:"batch_id"`
	PlanDigest      string    `json:"plan_digest"`
	TaskID          string    `json:"task_id"`
	RelativePath    string    `json:"relative_path"`
	SessionID       string    `json:"session_id"`
	ManifestDigest  string    `json:"manifest_digest"`
	ReceiverID      string    `json:"receiver_id"`
	FinalHash       string    `json:"final_blake3"`
	Size            int64     `json:"size"`
	Disposition     string    `json:"disposition"`
	VerifiedAt      time.Time `json:"verified_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	StatusSignature string    `json:"status_signature"`
	Challenge       string    `json:"challenge"`
	MAC             string    `json:"mac"`
}

type IncrementalStatus struct {
	receiver.SessionStatus
	Verification *FileVerificationProof `json:"verification,omitempty"`
}

type IncrementalHandlerOptions struct {
	Plan            *Plan
	Entry           Entry
	Manifest        *manifest.Manifest
	DestinationRoot string
	ReceiverID      string
	Secret          []byte
	StatusSecret    []byte
	Handler         http.Handler
	Status          func(string) (receiver.SessionStatus, bool)
	Skipped         bool
}

// HashStableFile hashes an existing regular file twice, checks its open-file
// identity and metadata around both reads, and checks its current safe path
// again. It does not infer equality from size, timestamps, or an old receipt.
// Other writers must be excluded after the returned observation; a filesystem
// cannot promise that externally writable content remains unchanged forever.
func HashStableFile(root, relativePath string) (string, int64, error) {
	return hashStableFile(root, relativePath, nil)
}

func hashStableFile(root, relativePath string, betweenReads func()) (string, int64, error) {
	return hashStableFileWithHooks(root, relativePath, stableHashHooks{betweenReads: betweenReads})
}

type stableHashHooks struct {
	beforeOpen   func()
	betweenReads func()
}

func hashStableFileWithHooks(root, relativePath string, hooks stableHashHooks) (string, int64, error) {
	target, err := SafeJoin(root, relativePath)
	if err != nil {
		return "", 0, err
	}
	before, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, errors.Join(ErrVerificationTargetMissing, err)
		}
		return "", 0, err
	}
	if !before.Mode().IsRegular() || isReparsePoint(before) {
		return "", 0, errors.New("verification target is not a regular file")
	}
	// Windows obtains Lstat file IDs lazily. Materialize this observation before
	// opening rather than loading both IDs from a possibly replaced pathname.
	if !os.SameFile(before, before) {
		return "", 0, errors.New("verification target identity cannot be observed")
	}
	if hooks.beforeOpen != nil {
		hooks.beforeOpen()
	}
	f, err := storageutil.OpenShared(target)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !sameFileObservation(before, opened) {
		return "", 0, errors.New("verification target changed before reading")
	}
	read := func() (string, error) {
		h := blake3.New()
		n, err := io.Copy(h, io.NewSectionReader(f, 0, opened.Size()))
		if err != nil {
			return "", err
		}
		if n != opened.Size() {
			return "", errors.New("verification target was truncated while reading")
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	first, err := read()
	if err != nil {
		return "", 0, err
	}
	if hooks.betweenReads != nil {
		hooks.betweenReads()
	}
	second, err := read()
	if err != nil {
		return "", 0, err
	}
	after, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if first != second || !sameFileObservation(opened, after) {
		return "", 0, errors.New("verification target changed while reading")
	}
	current, err := SafeJoin(root, relativePath)
	if err != nil {
		return "", 0, err
	}
	pathInfo, err := os.Lstat(current)
	if err != nil {
		return "", 0, err
	}
	if !os.SameFile(pathInfo, pathInfo) {
		return "", 0, errors.New("verification target path identity cannot be observed")
	}
	if !sameFileObservation(after, pathInfo) || isReparsePoint(pathInfo) {
		return "", 0, errors.New("verification target path changed while reading")
	}
	return second, opened.Size(), nil
}

func sameFileObservation(a, b os.FileInfo) bool {
	return a.Mode().IsRegular() && b.Mode().IsRegular() && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// InspectIncrementalTarget treats absent or different content as work to
// transfer. Unsafe paths and unstable/unreadable existing files are errors.
func InspectIncrementalTarget(root string, e Entry) (bool, error) {
	hash, size, err := HashStableFile(root, e.RelativePath)
	if errors.Is(err, ErrVerificationTargetMissing) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return size == e.Size && hash == e.FinalHash, nil
}

// NewIncrementalHandler wraps either a real Store or an existing-content route.
// Every completed status requires a fresh destination read. A changed completed
// destination returns a conflict so a caller cannot create a stale receipt;
// restarting the Receiver can safely choose transfer instead of reuse.
func NewIncrementalHandler(o IncrementalHandlerOptions) (http.Handler, error) {
	if o.Plan == nil || o.Manifest == nil || len(o.Secret) == 0 || o.ReceiverID == "" {
		return nil, errors.New("incremental verification requires a plan, manifest, secret and Receiver identity")
	}
	if o.Plan.Security != nil && (o.ReceiverID != o.Plan.Security.ReceiverID || o.Skipped && !o.Plan.Security.AllowIncrementalReuse) {
		return nil, errors.New("incremental verification differs from the signed Receiver or reuse policy")
	}
	if len(o.StatusSecret) == 0 {
		o.StatusSecret = o.Secret
	}
	if err := ValidRelativePath(o.Entry.RelativePath); err != nil {
		return nil, err
	}
	if _, err := SafeJoin(o.DestinationRoot, o.Entry.RelativePath); err != nil {
		return nil, err
	}
	found := false
	for _, entry := range o.Plan.Entries {
		if entry == o.Entry {
			found = true
			break
		}
	}
	if !found || o.Entry.ManifestDigest != manifest.IdentityDigest(o.Manifest) || o.Entry.SessionID != o.Manifest.SessionID || o.Entry.FileID != o.Manifest.FileID || o.Entry.FinalHash != o.Manifest.FinalFileHash || o.Entry.Size != o.Manifest.TotalFileSize {
		return nil, errors.New("incremental verification identity differs from signed plan")
	}
	if !validMAC(o.Plan.MAC, planMAC(o.Plan, o.Secret)) || !transfercrypto.VerifyManifestSignature(o.StatusSecret, manifest.AuthFields(o.Manifest), o.Manifest.ManifestSignature) {
		return nil, errors.New("incremental verification authentication failed")
	}
	if !o.Skipped && (o.Handler == nil || o.Status == nil) {
		return nil, errors.New("transferred verification requires the Receiver Store handler and status")
	}
	// Freeze the authenticated plan identity and key material used by this route.
	planDigest := o.Plan.Digest()
	batchID, expiresAt := o.Plan.BatchID, o.Plan.ExpiresAt
	o.Secret = append([]byte(nil), o.Secret...)
	o.StatusSecret = append([]byte(nil), o.StatusSecret...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			if o.Handler != nil {
				o.Handler.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/health" && r.Method == http.MethodGet {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Query().Get("session_id") != o.Entry.SessionID {
			http.Error(w, "unknown session", http.StatusNotFound)
			return
		}
		challenge := r.URL.Query().Get(VerificationNonceQuery)
		if challenge != "" && !validVerificationChallenge(challenge) {
			http.Error(w, "invalid verification nonce", http.StatusBadRequest)
			return
		}
		now := time.Now().UTC()
		if expiresAt.IsZero() || !now.Before(expiresAt) {
			http.Error(w, "batch expired", http.StatusGone)
			return
		}
		var status receiver.SessionStatus
		if o.Skipped {
			status = existingContentStatus(o.Manifest, o.StatusSecret, now, expiresAt)
		} else {
			var ok bool
			status, ok = o.Status(o.Entry.SessionID)
			if !ok {
				http.Error(w, "unknown session", http.StatusNotFound)
				return
			}
			if status.Lifecycle == "superseded" {
				http.Error(w, "destination superseded; restart with the current plan", http.StatusConflict)
				return
			}
		}
		response := IncrementalStatus{SessionStatus: status}
		if status.FinalFileVerified {
			if !transfercrypto.VerifyStatusSignature(o.StatusSecret, status.AuthFields(), status.Signature) || status.ManifestDigest != o.Entry.ManifestDigest || status.SessionID != o.Entry.SessionID || status.ExpectedFinalFileHash != o.Entry.FinalHash || status.ActualFinalFileHash != o.Entry.FinalHash || status.TotalChunks != o.Manifest.TotalChunks || status.CompletedChunks != o.Manifest.TotalChunks || status.Lifecycle != "completed" {
				http.Error(w, "Receiver completion authentication failed", http.StatusConflict)
				return
			}
			matched, err := InspectIncrementalTarget(o.DestinationRoot, o.Entry)
			if err != nil || !matched {
				http.Error(w, "destination changed or cannot be verified; restart Receiver to repair", http.StatusConflict)
				return
			}
			proofExpiry := expiresAt
			if status.ExpiresAt.IsZero() || !now.Before(status.ExpiresAt) {
				http.Error(w, "Receiver completion expired", http.StatusGone)
				return
			}
			if status.ExpiresAt.Before(proofExpiry) {
				proofExpiry = status.ExpiresAt
			}
			disposition := VerificationTransferred
			if o.Skipped {
				disposition = VerificationExistingReuse
			}
			observedAt := time.Now().UTC()
			if !observedAt.Before(proofExpiry) {
				http.Error(w, "verification expired while reading destination", http.StatusGone)
				return
			}
			proof := &FileVerificationProof{Version: 1, BatchID: batchID, PlanDigest: planDigest, TaskID: o.Entry.TaskID, RelativePath: o.Entry.RelativePath, SessionID: o.Entry.SessionID, ManifestDigest: o.Entry.ManifestDigest, ReceiverID: o.ReceiverID, FinalHash: o.Entry.FinalHash, Size: o.Entry.Size, Disposition: disposition, VerifiedAt: observedAt, ExpiresAt: proofExpiry, StatusSignature: status.Signature, Challenge: challenge}
			proof.MAC = fileVerificationMAC(proof, o.Secret)
			response.Verification = proof
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(response)
	}), nil
}

func existingContentStatus(m *manifest.Manifest, secret []byte, now, expiry time.Time) receiver.SessionStatus {
	s := receiver.SessionStatus{Version: 5, SessionID: m.SessionID, CompletedChunks: m.TotalChunks, TotalChunks: m.TotalChunks, ExpectedFinalFileHash: m.FinalFileHash, ActualFinalFileHash: m.FinalFileHash, FinalFileVerified: true, ManifestDigest: manifest.IdentityDigest(m), Lifecycle: "completed", CreatedAt: now, UpdatedAt: now, ExpiresAt: expiry, CryptoTimingComplete: false}
	for i := 0; i < m.TotalChunks; i++ {
		s.VerifiedChunks = append(s.VerifiedChunks, i)
		s.SatisfiedChunks = append(s.SatisfiedChunks, i)
	}
	if m.FormatVersion >= 3 {
		s.Version = 3
	}
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		s.Version = 4
		// A full current plaintext observation satisfies the file without claiming
		// that an Agent uploaded any erasure shards during this batch.
		s.VerifiedChunks = nil
		seen := map[int]bool{}
		for _, chunk := range m.Chunks {
			if !seen[chunk.GroupID] {
				seen[chunk.GroupID] = true
				s.ErasureGroups = append(s.ErasureGroups, protocol.ErasureGroupStatus{GroupID: chunk.GroupID, RequiredShards: chunk.DataShards, TotalShards: chunk.DataShards + chunk.ParityShards, Reconstructed: true})
			}
		}
	}
	s.Signature = transfercrypto.SignStatus(secret, s.AuthFields())
	return s
}

func validVerificationChallenge(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && value == hex.EncodeToString(decoded)
}

func fileVerificationMAC(p *FileVerificationProof, key []byte) string {
	copy := *p
	copy.MAC = ""
	return objectMAC("secure-transfer-batch-file-verification-v1", copy, key)
}

// VerifyFileVerification checks the fresh request binding and signed batch
// identity. The status HMAC and any strict Receiver evidence signature must also
// be verified by the caller using their configured current keyrings.
func VerifyFileVerification(p *Plan, e Entry, status receiver.SessionStatus, proof *FileVerificationProof, receiverID, challenge string, secret []byte, now time.Time) error {
	if p == nil || proof == nil || len(secret) == 0 || receiverID == "" || !validVerificationChallenge(challenge) {
		return errors.New("missing fresh destination verification proof")
	}
	if proof.Version != 1 || !validMAC(proof.MAC, fileVerificationMAC(proof, secret)) {
		return errors.New("destination verification proof authentication failed")
	}
	if p.Security != nil && (receiverID != p.Security.ReceiverID || proof.Disposition == VerificationExistingReuse && !p.Security.AllowIncrementalReuse) {
		return errors.New("destination verification proof violates the signed Receiver or reuse policy")
	}
	if !status.FinalFileVerified || proof.BatchID != p.BatchID || proof.PlanDigest != p.Digest() || proof.TaskID != e.TaskID || proof.RelativePath != e.RelativePath || proof.SessionID != e.SessionID || proof.ManifestDigest != e.ManifestDigest || proof.ReceiverID != receiverID || proof.FinalHash != e.FinalHash || proof.Size != e.Size || proof.StatusSignature != status.Signature || proof.Challenge != challenge || status.SessionID != e.SessionID || status.ManifestDigest != e.ManifestDigest || status.ExpectedFinalFileHash != e.FinalHash || status.ActualFinalFileHash != e.FinalHash {
		return errors.New("destination verification proof identity mismatch")
	}
	if proof.Disposition != VerificationTransferred && proof.Disposition != VerificationExistingReuse {
		return errors.New("invalid destination verification disposition")
	}
	if proof.VerifiedAt.IsZero() || proof.ExpiresAt.IsZero() || !proof.ExpiresAt.After(proof.VerifiedAt) || proof.VerifiedAt.After(now.Add(30*time.Second)) || !now.Before(proof.ExpiresAt) || proof.ExpiresAt.After(p.ExpiresAt) || proof.ExpiresAt.After(status.ExpiresAt) {
		return fmt.Errorf("destination verification proof expired or has invalid timestamps")
	}
	return nil
}
