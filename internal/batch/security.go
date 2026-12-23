package batch

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
)

// SecurityPolicy is signed with the whole ordered plan. Runtime keys and paths
// are deliberately absent: trust must be injected by each endpoint's operator.
type SecurityPolicy struct {
	CoordinatorID          string `json:"coordinator_id"`
	CoordinatorKeyID       string `json:"coordinator_key_id"`
	ReceiverID             string `json:"receiver_id"`
	ReceiverEvidenceKeyID  string `json:"receiver_evidence_key_id"`
	ReceiverEnvelopeKeyID  string `json:"receiver_envelope_key_id,omitempty"`
	RequireAgentSignatures bool   `json:"require_agent_signatures"`
	RequireProvenanceV2    bool   `json:"require_provenance_v2"`
	RequireCapabilities    bool   `json:"require_capabilities"`
	AllowIncrementalReuse  bool   `json:"allow_incremental_reuse"`
	ManifestVersion        int    `json:"manifest_version"`
	Encrypted              bool   `json:"encrypted"`
	StorageProfile         string `json:"storage_profile"`
	VerificationMode       string `json:"verification_mode"`
	DataShards             int    `json:"data_shards,omitempty"`
	ParityShards           int    `json:"parity_shards,omitempty"`
}

type SecurityOptions struct {
	CoordinatorKeys       *identity.Keyring           `json:"-"`
	AgentKeys             *identity.Keyring           `json:"-"`
	ReceiverEvidenceKeys  *identity.Keyring           `json:"-"`
	ReceiverPublicKeys    *keyenvelope.PublicKeyring  `json:"-"`
	ReceiverPrivateKeys   *keyenvelope.PrivateKeyring `json:"-"`
	CoordinatorSigningKey ed25519.PrivateKey          `json:"-"`
	ReceiverSigningKey    ed25519.PrivateKey          `json:"-"`
	SenderWrapKey         []byte                      `json:"-"`
	CapabilityIssuer      *capability.Issuer          `json:"-"`
	CapabilityVerifier    *capability.Verifier        `json:"-"`
}

func firstSecurity(values []SecurityOptions) SecurityOptions {
	if len(values) > 0 {
		return values[0]
	}
	return SecurityOptions{}
}
func signedBytes(domain string, value any) []byte {
	data, _ := json.Marshal(value)
	return append([]byte("secure-transfer/"+domain+"\x00"), data...)
}
func signObject(domain string, value any, key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, signedBytes(domain, value)))
}
func verifyObject(domain string, value any, signature string, key ed25519.PublicKey) bool {
	sig, err := base64.RawURLEncoding.Strict().DecodeString(signature)
	return err == nil && ed25519.Verify(key, signedBytes(domain, value), sig)
}
func planSigningValue(p *Plan) Plan { copy := *p; copy.MAC = ""; copy.Signature = ""; return copy }
func signPlan(p *Plan, key ed25519.PrivateKey) string {
	return signObject("batch-plan-v2", planSigningValue(p), key)
}

func prepareSecurityPolicy(o PrepareOptions) (*SecurityPolicy, error) {
	if o.ManifestVersion != 2 && o.ManifestVersion != 3 && o.ManifestVersion != 4 {
		return nil, errors.New("manifest version must be 2, 3 or 4")
	}
	if o.SecurityPolicy == nil {
		if o.ManifestVersion != 2 || o.EncryptChunks || o.StorageProfile != manifest.StorageProfileReplicated || o.VerificationMode != manifest.VerificationFullList {
			return nil, errors.New("advanced manifests require an explicitly signed batch security policy and trusted identities")
		}
		return nil, nil
	}
	policy := *o.SecurityPolicy
	policy.ManifestVersion = o.ManifestVersion
	policy.Encrypted = o.EncryptChunks
	policy.StorageProfile = o.StorageProfile
	policy.VerificationMode = o.VerificationMode
	if o.ManifestVersion == 4 {
		policy.DataShards = o.ErasureProfile.DataShards
		policy.ParityShards = o.ErasureProfile.ParityShards
	} else {
		policy.DataShards = 0
		policy.ParityShards = 0
	}
	if err := validatePolicy(&policy); err != nil {
		return nil, err
	}
	if len(o.Security.CoordinatorSigningKey) != ed25519.PrivateKeySize || o.Security.CoordinatorKeys == nil || o.Security.ReceiverEvidenceKeys == nil {
		return nil, errors.New("secure prepare requires Coordinator signing key and independent Coordinator/Receiver trusted public keyrings")
	}
	now := time.Now().UTC()
	public, err := o.Security.CoordinatorKeys.PublicKey(policy.CoordinatorID, policy.CoordinatorKeyID, now)
	if err != nil {
		return nil, err
	}
	if !o.Security.CoordinatorSigningKey.Public().(ed25519.PublicKey).Equal(public) {
		return nil, errors.New("Coordinator signing key does not match trusted plan identity")
	}
	if _, err := o.Security.ReceiverEvidenceKeys.PublicKey(policy.ReceiverID, policy.ReceiverEvidenceKeyID, now); err != nil {
		return nil, err
	}
	if o.ManifestVersion >= 3 && len(o.Security.SenderWrapKey) != transfercrypto.DataKeySize {
		return nil, errors.New("secure Sender recovery requires a private 32-byte wrap key")
	}
	if o.EncryptChunks {
		if o.Security.ReceiverPublicKeys == nil {
			return nil, errors.New("encrypted batch requires a trusted Receiver X25519 public keyring")
		}
		if _, err := o.Security.ReceiverPublicKeys.PublicKey(policy.ReceiverID, policy.ReceiverEnvelopeKeyID, now); err != nil {
			return nil, err
		}
	}
	return &policy, nil
}
func validatePolicy(p *SecurityPolicy) error {
	if p == nil || p.CoordinatorID == "" || p.CoordinatorKeyID == "" || p.ReceiverID == "" || p.ReceiverEvidenceKeyID == "" || len(p.ReceiverID) > 128 || len(p.CoordinatorID) > 128 {
		return errors.New("secure batch requires explicit Coordinator and Receiver identities/key IDs")
	}
	if !p.RequireAgentSignatures || !p.RequireProvenanceV2 {
		return errors.New("secure batch requires Agent signatures and provenance-v2; downgrade rejected")
	}
	if p.ManifestVersion < 2 || p.ManifestVersion > 4 {
		return errors.New("unsupported secure manifest version")
	}
	if p.StorageProfile != manifest.StorageProfileReplicated && p.StorageProfile != manifest.StorageProfileErasureCoded {
		return errors.New("unsupported secure storage profile")
	}
	if (p.ManifestVersion == 4) != (p.StorageProfile == manifest.StorageProfileErasureCoded) {
		return errors.New("v4 requires erasure-coded storage; replicated storage supports v2/v3")
	}
	if p.VerificationMode != manifest.VerificationFullList && p.VerificationMode != manifest.VerificationMerkleRoot {
		return errors.New("unsupported verification mode")
	}
	if p.ManifestVersion == 2 && (p.Encrypted || p.VerificationMode != manifest.VerificationFullList || p.RequireCapabilities) {
		return errors.New("v2 cannot satisfy encryption, Merkle-root or strict capability requirements")
	}
	if p.ManifestVersion == 4 && !p.Encrypted {
		return errors.New("v4 batch shards require encryption")
	}
	if p.ManifestVersion == 4 {
		if err := (erasure.Profile{DataShards: p.DataShards, ParityShards: p.ParityShards}).Validate(); err != nil {
			return err
		}
	} else if p.DataShards != 0 || p.ParityShards != 0 {
		return errors.New("replicated policy cannot claim erasure shards")
	}
	if p.Encrypted && p.ReceiverEnvelopeKeyID == "" {
		return errors.New("encrypted batch requires Receiver-bound key envelopes")
	}
	if !p.Encrypted && p.ReceiverEnvelopeKeyID != "" {
		return errors.New("unencrypted batch cannot claim a Receiver key envelope")
	}
	return nil
}
func validatePlanSecurity(p *Plan, o SecurityOptions) error {
	if p == nil || (p.Version != Version && p.Version != SecureVersion) {
		return errors.New("unsupported or missing batch security version")
	}
	if p.Version == Version {
		if p.Security != nil || p.Signature != "" {
			return errors.New("legacy batch cannot claim signed security policy")
		}
		return nil
	}
	if err := validatePolicy(p.Security); err != nil {
		return err
	}
	if o.CoordinatorKeys == nil {
		return errors.New("signed batch requires an independent trusted Coordinator public keyring")
	}
	key, err := o.CoordinatorKeys.PublicKey(p.Security.CoordinatorID, p.Security.CoordinatorKeyID, p.CreatedAt)
	if err != nil {
		return err
	}
	if !verifyObject("batch-plan-v2", planSigningValue(p), p.Signature, key) {
		return errors.New("batch Coordinator signature invalid")
	}
	return nil
}
func validateReceiverSecurity(p *Plan, o SecurityOptions) error {
	if p.Version == Version {
		return nil
	}
	if len(o.ReceiverSigningKey) != ed25519.PrivateKeySize || o.ReceiverEvidenceKeys == nil {
		return errors.New("secure Receiver requires its evidence signing key and independently trusted public keyring")
	}
	now := time.Now().UTC()
	public, err := o.ReceiverEvidenceKeys.PublicKey(p.Security.ReceiverID, p.Security.ReceiverEvidenceKeyID, now)
	if err != nil {
		return err
	}
	if !o.ReceiverSigningKey.Public().(ed25519.PublicKey).Equal(public) {
		return errors.New("Receiver private signing key differs from the signed batch destination")
	}
	if p.Security.Encrypted {
		if o.ReceiverPrivateKeys == nil {
			return errors.New("encrypted Receiver requires its private X25519 keyring")
		}
		private, err := o.ReceiverPrivateKeys.PrivateKey(p.Security.ReceiverID, p.Security.ReceiverEnvelopeKeyID, now)
		if err != nil {
			return err
		}
		clear(private)
	}
	return nil
}
func validateManifestPolicy(p *Plan, e Entry, m *manifest.Manifest) error {
	if p.Version == Version {
		return nil
	}
	s := p.Security
	if m.FormatVersion == 4 && (m.ErasureCoding.DataShards != s.DataShards || m.ErasureCoding.ParityShards != s.ParityShards) {
		return errors.New("per-file erasure parameters contradict signed batch policy")
	}
	if e.ManifestVersion != s.ManifestVersion || e.Encrypted != s.Encrypted || e.StorageProfile != s.StorageProfile || e.VerificationMode != s.VerificationMode {
		return errors.New("per-file security profile contradicts the signed batch policy")
	}
	if s.Encrypted {
		env := m.KeyEnvelope
		if env == nil || env.ReceiverID != s.ReceiverID || env.ReceiverKeyID != s.ReceiverEnvelopeKeyID || env.SenderKeyID != s.CoordinatorKeyID || env.SessionID != m.SessionID || env.ManifestID != m.ManifestID || env.ManifestBindingDigest != manifest.EnvelopeBindingDigest(m) {
			return errors.New("file key envelope does not bind the signed batch identities")
		}
		if env.CreatedAt.Before(p.CreatedAt.Add(-time.Second)) || env.ExpiresAt.After(p.ExpiresAt) || !env.ExpiresAt.After(env.CreatedAt) {
			return errors.New("file key envelope validity contradicts signed batch")
		}
	} else if m.KeyEnvelope != nil {
		return errors.New("unencrypted policy contains a key envelope")
	}
	return nil
}
func prepareFileManifest(ctx context.Context, o PrepareOptions, p *Plan, source string, secret []byte) (*manifest.Manifest, error) {
	if p.Version == Version {
		return manifest.GenerateFromFile(ctx, source, o.ChunkSize, "", secret)
	}
	random, err := manifest.NewSessionID()
	if err != nil {
		return nil, err
	}
	session := p.BatchID + "-" + random
	var dataKey []byte
	if o.EncryptChunks {
		dataKey, err = transfercrypto.GenerateDataKey()
		if err != nil {
			return nil, err
		}
		defer clear(dataKey)
	}
	var m *manifest.Manifest
	switch o.ManifestVersion {
	case 2:
		m, err = manifest.GenerateFromFileWithOptions(ctx, source, o.ChunkSize, session, "v1", "default", secret)
	case 3:
		m, err = manifest.GenerateV3(ctx, source, o.ChunkSize, session, "v1", "default", secret, manifest.GenerateOptions{VerificationMode: o.VerificationMode, DataKey: dataKey})
	case 4:
		m, err = manifest.GenerateErasureV4(ctx, source, o.ChunkSize, session, "v1", "default", secret, dataKey, o.VerificationMode, o.ErasureProfile)
	}
	if err != nil {
		return nil, err
	}
	if o.EncryptChunks {
		public, err := o.Security.ReceiverPublicKeys.PublicKey(p.Security.ReceiverID, p.Security.ReceiverEnvelopeKeyID, p.CreatedAt)
		if err != nil {
			return nil, err
		}
		if err := manifest.AttachKeyEnvelope(m, secret, dataKey, public, p.Security.ReceiverID, p.Security.ReceiverEnvelopeKeyID, p.Security.CoordinatorKeyID, p.CreatedAt, p.ExpiresAt); err != nil {
			return nil, err
		}
	}
	// Resume material is encrypted separately and contains the original session,
	// nonces and key. It is never served, copied into a receipt or published to NATS.
	if o.ManifestVersion >= 3 {
		sum := sha256.Sum256([]byte(p.BatchID + "\x00" + relativeSource(o.SourceRoot, source)))
		id := hex.EncodeToString(sum[:16])
		dir, err := SafeJoin(o.StateRoot, "files/"+id)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		if err := sender.SaveResumeState(filepath.Join(dir, "sender.resume.json"), source, m, dataKey, o.Security.SenderWrapKey); err != nil {
			return nil, err
		}
	}
	return m, nil
}
func relativeSource(root, source string) string {
	abs, _ := filepath.Abs(root)
	rel, _ := filepath.Rel(abs, source)
	return filepath.ToSlash(rel)
}
func profileOf(m *manifest.Manifest) string {
	if m.StorageProfile == "" {
		return manifest.StorageProfileReplicated
	}
	return m.StorageProfile
}
func verificationOf(m *manifest.Manifest) string {
	if m.VerificationMode == "" {
		return manifest.VerificationFullList
	}
	return m.VerificationMode
}

type SecurityRuntime struct {
	Plan    *Plan
	Options SecurityOptions
	Replay  *identity.ReplayVerifier
}

func (r *SecurityRuntime) ValidateIssuer() error {
	if r.Plan.Version == Version || !r.Plan.Security.RequireCapabilities {
		return nil
	}
	i := r.Options.CapabilityIssuer
	p := r.Plan.Security
	if i == nil || i.IssuerID != p.CoordinatorID || i.KeyID != p.CoordinatorKeyID || len(i.PrivateKey) != ed25519.PrivateKeySize || i.TTL <= 0 || i.TTL > capability.MaxLifetime {
		return errors.New("capability-bound Coordinator requires its matching trusted signing key")
	}
	public, err := r.Options.CoordinatorKeys.PublicKey(p.CoordinatorID, p.CoordinatorKeyID, time.Now().UTC())
	if err != nil {
		return err
	}
	if !i.PrivateKey.Public().(ed25519.PublicKey).Equal(public) {
		return errors.New("capability issuer signing key does not match signed batch Coordinator")
	}
	return nil
}

// Security expiry is an admission budget, never evidence against an Agent.
// Require enough validity for the configured slow-transfer lease before work
// is sent; capabilities cannot outlive the signed batch.
func (r *SecurityRuntime) ValidateLeaseBudget(lease time.Duration) error {
	if r.Plan.Version == Version || !r.Plan.Security.RequireCapabilities {
		return nil
	}
	if err := r.ValidateIssuer(); err != nil {
		return err
	}
	if lease <= 0 || r.Options.CapabilityIssuer.TTL <= lease {
		return errors.New("capability-ttl must exceed the rate-aware transfer lease budget; increase TTL within protocol limit or prepare an explicitly different policy")
	}
	if time.Until(r.Plan.ExpiresAt) <= lease {
		return errors.New("signed batch expiry leaves insufficient transfer lease budget")
	}
	return nil
}

func NewSecurityRuntime(p *Plan, o SecurityOptions) (*SecurityRuntime, error) {
	if p == nil {
		return nil, errors.New("missing batch plan")
	}
	r := &SecurityRuntime{Plan: p, Options: o, Replay: identity.NewReplayVerifier(2*time.Minute, 100000)}
	if p.Version == Version {
		return r, nil
	}
	if err := validatePlanSecurity(p, o); err != nil {
		return nil, err
	}
	if err := o.CoordinatorKeys.CurrentlyAuthorized(p.Security.CoordinatorID, p.Security.CoordinatorKeyID, time.Now().UTC()); err != nil {
		return nil, err
	}
	if o.AgentKeys == nil || o.ReceiverEvidenceKeys == nil {
		return nil, errors.New("secure runtime requires trusted Agent and Receiver evidence keyrings")
	}
	if _, err := o.ReceiverEvidenceKeys.PublicKey(p.Security.ReceiverID, p.Security.ReceiverEvidenceKeyID, time.Now().UTC()); err != nil {
		return nil, err
	}
	if p.Security.RequireCapabilities && (o.CapabilityVerifier == nil) {
		return nil, errors.New("signed capability policy requires a configured verifier")
	}
	return r, nil
}
func (r *SecurityRuntime) ConfigureConfig(c scheduler.Config) (scheduler.Config, error) {
	if r.Plan.Version == Version {
		return c, nil
	}
	p := r.Plan.Security
	if c.PolicyVersion == "" {
		c = scheduler.DefaultConfig()
	}
	if c.PolicyVersion == scheduler.DefaultConfig().PolicyVersion {
		c.PolicyVersion = "dual-trust-v5-provenance2"
		c.RequireProvenance = true
		c.EnableAuthenticatedRepeatGate = true
		c.EvidenceDestination = p.ReceiverID
	}
	if c.PolicyVersion != "dual-trust-v5-provenance2" || !c.RequireProvenance || !c.EnableAuthenticatedRepeatGate || c.EvidenceDestination != p.ReceiverID {
		return c, errors.New("scheduler configuration contradicts signed provenance-v2 batch policy")
	}
	return c, c.Validate()
}
func (r *SecurityRuntime) ConfigureState(s *scheduler.State, m *manifest.Manifest) error {
	if r.Plan.Version == Version {
		return s.SetPolicy(scheduler.PolicyDualTrustAdaptive)
	}
	s.EvidenceKeyring = r.Options.AgentKeys
	s.ReceiverEvidenceKeyring = r.Options.ReceiverEvidenceKeys
	if err := s.SetPolicy(scheduler.PolicyDualTrustProvenanceV2); err != nil {
		return err
	}
	return s.ValidateEvidencePath(m, true)
}
func (r *SecurityRuntime) ValidateHeartbeat(h protocol.AgentHeartbeat, now time.Time) error {
	if r.Plan.Version == Version {
		return nil
	}
	if h.ProtocolVersion < 2 || h.AgentKeyID == "" || h.RequestID == "" {
		return errors.New("signed Agent heartbeat required")
	}
	key, err := r.Options.AgentKeys.PublicKey(h.AgentID, h.AgentKeyID, now)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentHeartbeatSignature(key, h) {
		return errors.New("Agent heartbeat Ed25519 signature invalid")
	}
	return r.Replay.ValidateTimestampAndNonce(h.AgentID, h.AgentKeyID, h.RequestID, "heartbeat", h.Timestamp, now)
}
func (r *SecurityRuntime) ValidateResult(result protocol.ChunkResult, m *manifest.Manifest, now time.Time) error {
	if r.Plan.Version == Version {
		return nil
	}
	if result.ProtocolVersion < 2 || result.ManifestID != m.ManifestID || result.ManifestDigest != manifest.IdentityDigest(m) {
		return errors.New("signed Agent result manifest binding invalid")
	}
	key, err := r.Options.AgentKeys.PublicKey(result.AgentID, result.AgentKeyID, now)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentResultSignature(key, result) {
		return errors.New("Agent result Ed25519 signature invalid")
	}
	if err := r.Replay.ValidateTimestampAndNonce(result.AgentID, result.AgentKeyID, result.RequestID, result.SessionID, result.CompletedAt, now); err != nil {
		return err
	}
	if r.Plan.Security.RequireCapabilities {
		if result.ChunkIndex < 0 || result.ChunkIndex >= len(m.Chunks) {
			return errors.New("capability result chunk out of range")
		}
		c := m.Chunks[result.ChunkIndex]
		ctx := capability.Context{AgentID: result.AgentID, AgentKeyID: result.AgentKeyID, SessionID: m.SessionID, ManifestDigest: manifest.IdentityDigest(m), StorageProfile: profileOf(m), GroupID: c.GroupID, ChunkIndex: c.Index, ShardIndex: c.ShardIndex, ShardRole: c.ShardRole, AssignmentID: assignmentID(m, c.Index, result.Attempt), Attempt: result.Attempt}
		_, err := r.Options.CapabilityVerifier.ValidateAt(result.CapabilityToken, ctx, capability.OperationPublishResult, result.CompletedAt, now, true)
		return err
	}
	return nil
}
func (r *SecurityRuntime) AuthorizeTask(s *scheduler.State, m *manifest.Manifest, task *protocol.ChunkTask, now time.Time) error {
	task.ManifestID = m.ManifestID
	if r.Plan.Version == Version {
		return nil
	}
	task.EvidenceProtocol = 2
	task.EvidenceDestination = r.Plan.Security.ReceiverID
	if r.Plan.Security.RequireCapabilities {
		issuer := r.Options.CapabilityIssuer
		stats := s.Agents[task.AgentHint]
		if issuer == nil || stats == nil || stats.AgentKeyID == "" {
			return errors.New("capability task requires an authenticated Agent and configured issuer")
		}
		if issuer.IssuerID != r.Plan.Security.CoordinatorID || issuer.KeyID != r.Plan.Security.CoordinatorKeyID {
			return errors.New("capability issuer differs from signed batch Coordinator")
		}
		c := task.Chunk
		ctx := capability.Context{AgentID: task.AgentHint, AgentKeyID: stats.AgentKeyID, SessionID: m.SessionID, ManifestDigest: manifest.IdentityDigest(m), StorageProfile: profileOf(m), GroupID: c.GroupID, ChunkIndex: c.Index, ShardIndex: c.ShardIndex, ShardRole: c.ShardRole, AssignmentID: assignmentID(m, c.Index, task.Attempt), Attempt: task.Attempt}
		bounded := *issuer
		if remaining := r.Plan.ExpiresAt.Sub(now); remaining < bounded.TTL {
			bounded.TTL = remaining
		}
		if bounded.TTL <= s.LeaseTimeout {
			return errors.New("capability validity leaves insufficient transfer lease budget")
		}
		token, err := bounded.Issue(ctx, []string{capability.OperationFetch, capability.OperationDeliver, capability.OperationPublishResult}, now)
		if err != nil {
			return err
		}
		task.CapabilityToken = token
	}
	return nil
}
func assignmentID(m *manifest.Manifest, index, attempt int) string {
	return fmt.Sprintf("task:%s:%s:%d:%d", m.FileID, m.SessionID, index, attempt)
}

func VerifiedForRecovery(s receiver.SessionStatus) []int {
	if s.Version >= 3 {
		return s.SatisfiedChunks
	}
	return s.VerifiedChunks
}
func ValidateFileStatus(s receiver.SessionStatus, m *manifest.Manifest, key []byte, complete bool) error {
	return ValidateFileStatusWithReuse(s, m, key, complete, false)
}

// Reused must come from a separately authenticated, policy-authorized existing
// content proof. It allows satisfied plaintext without inventing Agent shards.
func ValidateFileStatusWithReuse(s receiver.SessionStatus, m *manifest.Manifest, key []byte, complete, reused bool) error {
	if m == nil || m.TotalChunks < 0 || len(m.Chunks) != m.TotalChunks {
		return errors.New("invalid file manifest for Receiver status")
	}
	if s.Version < 2 || s.Version > 5 || (m.FormatVersion >= 3 && s.Version < 3) || s.SessionID != m.SessionID || s.ManifestDigest != manifest.IdentityDigest(m) || s.TotalChunks != m.TotalChunks || s.ExpectedFinalFileHash != m.FinalFileHash || !transfercrypto.VerifyStatusSignature(key, s.AuthFields(), s.Signature) {
		return errors.New("receiver status authentication or manifest binding failed")
	}
	if !complete && (s.ExpiresAt.IsZero() || time.Now().After(s.ExpiresAt) || s.Lifecycle == "expired") {
		return errors.New("receiver resume state expired")
	}
	switch s.Lifecycle {
	case "created", "active", "recovering", "completed":
	default:
		return errors.New("unsupported receiver lifecycle")
	}
	if err := validIndices(s.VerifiedChunks, m.TotalChunks); err != nil {
		return err
	}
	recovered := VerifiedForRecovery(s)
	if err := validIndices(recovered, m.TotalChunks); err != nil {
		return err
	}
	if len(recovered) != s.CompletedChunks {
		return errors.New("receiver completed count differs from satisfied bitmap")
	}
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		if m.ErasureCoding.DataShards < 1 || m.ErasureCoding.ParityShards < 1 {
			return errors.New("invalid authenticated erasure profile")
		}
		if s.Version < 4 {
			return errors.New("erasure status requires authenticated reconstructed groups")
		}
		width := m.ErasureCoding.DataShards + m.ErasureCoding.ParityShards
		groups := (m.TotalChunks + width - 1) / width
		seen := map[int]bool{}
		verifiedCounts := map[int]int{}
		for _, index := range s.VerifiedChunks {
			verifiedCounts[m.Chunks[index].GroupID]++
		}
		satisfiedSet := map[int]bool{}
		for _, index := range s.SatisfiedChunks {
			satisfiedSet[index] = true
		}
		reconstructed := map[int]bool{}
		// A previously published plaintext is authoritative even if its retained
		// shard files were later removed. Callers must also verify the fresh current
		// content proof (or Receiver attestation); this does not invent uploads.
		publishedFinal := s.FinalFileVerified && s.Lifecycle == "completed" && s.ActualFinalFileHash == m.FinalFileHash
		for _, group := range s.ErasureGroups {
			if group.GroupID < 0 || group.GroupID >= groups || seen[group.GroupID] || group.RequiredShards != m.ErasureCoding.DataShards || group.TotalShards != width || group.VerifiedShards < 0 || group.VerifiedShards > width || (!reused && !publishedFinal && group.Reconstructed && group.VerifiedShards < group.RequiredShards) {
				return errors.New("invalid authenticated erasure group status")
			}
			if group.VerifiedShards != verifiedCounts[group.GroupID] {
				return errors.New("erasure verified count differs from actual uploaded shard bitmap")
			}
			seen[group.GroupID] = true
			reconstructed[group.GroupID] = group.Reconstructed
		}
		if len(seen) != groups {
			return errors.New("missing authenticated erasure group")
		}
		for _, chunk := range m.Chunks {
			if satisfiedSet[chunk.Index] != reconstructed[chunk.GroupID] {
				return errors.New("satisfied shard bitmap differs from reconstructed group content")
			}
		}
		if complete || s.FinalFileVerified {
			if len(seen) != groups {
				return errors.New("missing reconstructed erasure group")
			}
			for _, group := range s.ErasureGroups {
				if !group.Reconstructed {
					return errors.New("unreconstructed erasure group")
				}
			}
		}
	}
	if m.StorageProfile != manifest.StorageProfileErasureCoded && s.Version >= 3 {
		verifiedSet := map[int]bool{}
		for _, i := range s.VerifiedChunks {
			verifiedSet[i] = true
		}
		if len(s.SatisfiedChunks) != len(s.VerifiedChunks) {
			return errors.New("replicated satisfied bitmap differs from verified bitmap")
		}
		for _, i := range s.SatisfiedChunks {
			if !verifiedSet[i] {
				return errors.New("replicated satisfied bitmap differs from verified bitmap")
			}
		}
	}
	if complete || s.FinalFileVerified {
		if !s.FinalFileVerified || s.ActualFinalFileHash != m.FinalFileHash || s.Lifecycle != "completed" || len(recovered) != m.TotalChunks {
			return errors.New("file has not verified and committed")
		}
	}
	return nil
}
func validIndices(indices []int, total int) error {
	if total < 0 {
		return errors.New("negative receiver chunk count")
	}
	seen := map[int]bool{}
	for _, i := range indices {
		if i < 0 || i >= total || seen[i] {
			return errors.New("invalid receiver chunk bitmap")
		}
		seen[i] = true
	}
	return nil
}
