// Package batch orchestrates independently authenticated file transfers.
// Paths are local policy; no path received from an Agent is used for storage.
package batch

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/zeebo/blake3"
)

const Version = 1
const SecureVersion = 2
const MaxFiles = 10000

type Entry struct {
	TaskID             string       `json:"task_id"`
	RelativePath       string       `json:"relative_path"`
	FileID             string       `json:"file_id"`
	SessionID          string       `json:"session_id"`
	ManifestDigest     string       `json:"manifest_digest"`
	Size               int64        `json:"size"`
	FinalHash          string       `json:"final_blake3"`
	Priority           qos.Priority `json:"priority"`
	Weight             int          `json:"weight"`
	MaxInFlight        int          `json:"max_inflight"`
	RateBytesPerSecond int64        `json:"rate_bytes_per_second"`
	FileVersion        string       `json:"file_version,omitempty"`
	ManifestID         string       `json:"manifest_id,omitempty"`
	ManifestVersion    int          `json:"manifest_version,omitempty"`
	StorageProfile     string       `json:"storage_profile,omitempty"`
	VerificationMode   string       `json:"verification_mode,omitempty"`
	Encrypted          bool         `json:"encrypted,omitempty"`
	TotalChunks        int          `json:"total_chunks,omitempty"`
}

type Plan struct {
	Version   int             `json:"version"`
	BatchID   string          `json:"batch_id"`
	CreatedAt time.Time       `json:"created_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	Entries   []Entry         `json:"entries"`
	MAC       string          `json:"mac"`
	Security  *SecurityPolicy `json:"security,omitempty"`
	Signature string          `json:"signature,omitempty"`
}

type PrepareOptions struct {
	SourceRoot, StateRoot string
	Selected              []string
	ChunkSize             int64
	Retention             time.Duration
	Priority              qos.Priority
	Weight, MaxInFlight   int
	RateBytesPerSecond    int64
	Tasks                 map[string]TaskOptions
	ManifestVersion       int
	VerificationMode      string
	EncryptChunks         bool
	StorageProfile        string
	ErasureProfile        erasure.Profile
	Security              SecurityOptions
	SecurityPolicy        *SecurityPolicy
}

// TaskOptions are signed into the plan; keys use canonical relative paths.
type TaskOptions struct {
	Priority           qos.Priority `json:"priority"`
	Weight             int          `json:"weight"`
	MaxInFlight        int          `json:"max_inflight"`
	RateBytesPerSecond int64        `json:"rate_bytes_per_second"`
}

func Prepare(ctx context.Context, o PrepareOptions, secret []byte) (*Plan, error) {
	if o.ManifestVersion == 0 {
		o.ManifestVersion = 2
	}
	if o.VerificationMode == "" {
		o.VerificationMode = manifest.VerificationFullList
	}
	if o.StorageProfile == "" {
		o.StorageProfile = manifest.StorageProfileReplicated
	}
	policy, err := prepareSecurityPolicy(o)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("authentication secret required")
	}
	if o.ChunkSize <= 0 || o.ChunkSize > 128<<20 {
		return nil, errors.New("chunk size must be between 1 and 134217728 bytes")
	}
	if o.Retention <= 0 {
		o.Retention = 24 * time.Hour
	}
	if o.Priority == "" {
		o.Priority = qos.PriorityNormal
	}
	if o.Weight == 0 {
		o.Weight = 1
	}
	if o.MaxInFlight == 0 {
		o.MaxInFlight = 1
	}
	if err := validateTask(Entry{Priority: o.Priority, Weight: o.Weight, MaxInFlight: o.MaxInFlight, RateBytesPerSecond: o.RateBytesPerSecond}); err != nil {
		return nil, err
	}
	source, err := filepath.Abs(o.SourceRoot)
	if err != nil {
		return nil, err
	}
	state, err := filepath.Abs(o.StateRoot)
	if err != nil {
		return nil, err
	}
	if within(source, state) || within(state, source) {
		return nil, errors.New("source and batch state roots must not overlap")
	}
	names, err := Discover(source, o.Selected)
	if err != nil {
		return nil, err
	}
	if (len(names) == 0 && policy == nil) || len(names) > MaxFiles {
		return nil, fmt.Errorf("legacy batch must contain 1..%d regular files; signed secure batches support an authenticated empty snapshot", MaxFiles)
	}
	selected := map[string]bool{}
	for _, name := range names {
		selected[name] = true
	}
	for name := range o.Tasks {
		if !selected[name] {
			return nil, fmt.Errorf("task configuration refers to an unselected file %q", name)
		}
	}
	if err := os.MkdirAll(state, 0700); err != nil {
		return nil, err
	}
	unlock, err := lockRole(state, "prepare")
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Lstat(filepath.Join(state, "batch.json")); err == nil {
		return nil, errors.New("batch already prepared; use run --resume rather than regenerate identities")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	id, err := manifest.NewSessionID()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	p := &Plan{Version: Version, BatchID: id, CreatedAt: now, ExpiresAt: now.Add(o.Retention), Entries: []Entry{}}
	if policy != nil {
		p.Version = SecureVersion
		p.Security = policy
	}
	for _, rel := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src, err := SafeJoin(source, rel)
		if err != nil {
			return nil, err
		}
		m, err := prepareFileManifest(ctx, o, p, src, secret)
		if err != nil {
			return nil, fmt.Errorf("prepare %s: %w", rel, err)
		}
		sum := sha256.Sum256([]byte(id + "\x00" + rel))
		taskID := hex.EncodeToString(sum[:16])
		dir, err := SafeJoin(state, "files/"+taskID)
		if err != nil {
			return nil, err
		}
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		if err = storageutil.WriteJSON(filepath.Join(dir, "manifest.json"), ".manifest-", m); err != nil {
			return nil, err
		}
		e := Entry{TaskID: taskID, RelativePath: rel, FileID: m.FileID, SessionID: m.SessionID, ManifestDigest: manifest.IdentityDigest(m), Size: m.TotalFileSize, FinalHash: m.FinalFileHash, Priority: o.Priority, Weight: o.Weight, MaxInFlight: o.MaxInFlight, RateBytesPerSecond: o.RateBytesPerSecond}
		if p.Version == SecureVersion {
			e.FileVersion = m.FileVersion
			e.ManifestID = m.ManifestID
			e.ManifestVersion = m.FormatVersion
			e.StorageProfile = profileOf(m)
			e.VerificationMode = verificationOf(m)
			e.Encrypted = m.Encryption.Enabled
			e.TotalChunks = m.TotalChunks
		}
		if task, ok := o.Tasks[rel]; ok {
			if task.Priority != "" {
				e.Priority = task.Priority
			}
			if task.Weight != 0 {
				e.Weight = task.Weight
			}
			if task.MaxInFlight != 0 {
				e.MaxInFlight = task.MaxInFlight
			}
			e.RateBytesPerSecond = task.RateBytesPerSecond
		}
		if err := validateTask(e); err != nil {
			return nil, fmt.Errorf("task %s: %w", rel, err)
		}
		p.Entries = append(p.Entries, e)
	}
	if p.Version == SecureVersion {
		p.Signature = signPlan(p, o.Security.CoordinatorSigningKey)
	}
	p.MAC = planMAC(p, secret)
	if err := storageutil.WriteJSON(filepath.Join(state, "batch.json"), ".batch-", p); err != nil {
		return nil, err
	}
	return p, nil
}

func Load(state string, secret []byte, security ...SecurityOptions) (*Plan, error) {
	var p Plan
	if err := readJSON(filepath.Join(state, "batch.json"), &p); err != nil {
		return nil, err
	}
	if (p.Version != Version && p.Version != SecureVersion) || (len(p.Entries) == 0 && p.Version == Version) || len(p.Entries) > MaxFiles || p.BatchID == "" {
		return nil, errors.New("unsupported or invalid batch plan")
	}
	if len(secret) == 0 || !validMAC(p.MAC, planMAC(&p, secret)) {
		return nil, errors.New("batch manifest authentication failed")
	}
	if err := validatePlanSecurity(&p, firstSecurity(security)); err != nil {
		return nil, err
	}
	if p.ExpiresAt.IsZero() || !p.ExpiresAt.After(p.CreatedAt) {
		return nil, errors.New("invalid batch expiry")
	}
	seen := map[string]bool{}
	sessions := map[string]bool{}
	paths := make([]string, 0, len(p.Entries))
	for _, e := range p.Entries {
		decoded, err := hex.DecodeString(e.TaskID)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != e.TaskID || seen[e.TaskID] || sessions[e.SessionID] {
			return nil, errors.New("invalid or duplicate task/session identity")
		}
		if err := ValidRelativePath(e.RelativePath); err != nil {
			return nil, err
		}
		if err := validateTask(e); err != nil {
			return nil, err
		}
		if e.Size < 0 {
			return nil, errors.New("negative file size")
		}
		seen[e.TaskID] = true
		sessions[e.SessionID] = true
		paths = append(paths, e.RelativePath)
		if p.Version == Version && (e.ManifestVersion != 0 || e.FileVersion != "" || e.ManifestID != "" || e.StorageProfile != "" || e.VerificationMode != "" || e.Encrypted || e.TotalChunks != 0) {
			return nil, errors.New("legacy plan cannot contain advanced manifest entries")
		}
		if p.Version == SecureVersion && !strings.HasPrefix(e.SessionID, p.BatchID+"-") {
			return nil, errors.New("secure file session does not bind the batch identity")
		}
		m, err := LoadFile(state, e, secret)
		if err != nil {
			return nil, err
		}
		if err := validateManifestPolicy(&p, e, m); err != nil {
			return nil, err
		}
	}
	if err := validatePathSet(paths); err != nil {
		return nil, err
	}
	return &p, nil
}

func LoadFile(state string, e Entry, secret []byte) (*manifest.Manifest, error) {
	path, err := SafeJoin(state, "files/"+e.TaskID+"/manifest.json")
	if err != nil {
		return nil, err
	}
	m, err := manifest.Load(path)
	if err != nil {
		return nil, err
	}
	if e.ManifestVersion == 0 {
		if m.FormatVersion != 2 || m.Encryption.Enabled || m.KeyEnvelope != nil || (m.StorageProfile != "" && m.StorageProfile != manifest.StorageProfileReplicated) {
			return nil, errors.New("legacy batch supports v2 replicated manifests only; prepare a signed secure batch for advanced security/storage")
		}
	} else if m.FormatVersion != e.ManifestVersion || m.FileVersion != e.FileVersion || m.ManifestID != e.ManifestID || m.TotalChunks != e.TotalChunks || profileOf(m) != e.StorageProfile || verificationOf(m) != e.VerificationMode || m.Encryption.Enabled != e.Encrypted {
		return nil, errors.New("manifest security profile differs from signed batch entry")
	}
	if !transfercrypto.VerifyManifestSignature(secret, manifest.AuthFields(m), m.ManifestSignature) {
		return nil, errors.New("file manifest authentication failed")
	}
	if m.FileID != e.FileID || m.SessionID != e.SessionID || manifest.IdentityDigest(m) != e.ManifestDigest || m.TotalFileSize != e.Size || m.FinalFileHash != e.FinalHash {
		return nil, errors.New("file manifest does not match authenticated batch entry")
	}
	return m, nil
}

func validateTask(e Entry) error {
	switch e.Priority {
	case qos.PriorityBackground, qos.PriorityNormal, qos.PriorityUrgent:
	default:
		return errors.New("priority must be background, normal or urgent")
	}
	if e.Weight < 1 || e.Weight > 1000 || e.MaxInFlight < 1 || e.MaxInFlight > 1024 || e.RateBytesPerSecond < 0 {
		return errors.New("invalid task weight, concurrency or rate")
	}
	return nil
}

func (p *Plan) Digest() string {
	copy := *p
	copy.MAC = ""
	data, _ := json.Marshal(copy)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func planMAC(p *Plan, key []byte) string {
	copy := *p
	copy.MAC = ""
	domain := "secure-transfer-batch-plan-v1"
	if p.Version == SecureVersion {
		domain = "secure-transfer-batch-plan-v2"
	}
	return objectMAC(domain, copy, key)
}
func objectMAC(domain string, v any, key []byte) string {
	data, _ := json.Marshal(v)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain + "\x00"))
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}
func validMAC(a, b string) bool {
	x, e := hex.DecodeString(a)
	y, f := hex.DecodeString(b)
	return e == nil && f == nil && len(x) == sha256.Size && hmac.Equal(x, y)
}
func readJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, 32<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	return nil
}
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := blake3.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}
func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && (rel == "." || (rel != ".." && !isParentRelative(rel)))
}
func isParentRelative(rel string) bool {
	return len(rel) > 3 && rel[:3] == ".."+string(os.PathSeparator)
}
