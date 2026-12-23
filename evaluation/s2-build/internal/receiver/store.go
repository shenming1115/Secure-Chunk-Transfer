package receiver

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/versionstore"
	"github.com/zeebo/blake3"
)

const uploadFieldChunk = "chunk"

var (
	ErrNoManifest            = errors.New("at least one manifest is required")
	ErrDuplicateIndex        = errors.New("manifest contains duplicate chunk index")
	ErrFinalFileHashMismatch = errors.New("final file hash mismatch")
)

type Store struct {
	evidenceSigningKey  ed25519.PrivateKey
	evidenceKeyID       string
	requireProvenanceV2 bool
	mu                  sync.Mutex
	writer              *storageutil.FileLock
	history             *versionstore.Store
	historyRel          string
	historyGeneration   uint64
	publishedInfo       os.FileInfo
	superseded          bool
	closed              bool

	out            *os.File
	outPath        string
	partialPath    string
	staged         bool
	publishPending bool

	secret []byte

	sessions               map[string]*sessionState
	completed              map[string]map[int]protocol.Chunk
	usedNonce              map[string]map[string]struct{}
	finalHash              map[string]string
	finalVerified          map[string]bool
	finalError             map[string]string
	maxChunkBytes          int64
	maxStagingBytes        int64
	maxLedgerBytes         int64
	stagingReservation     uint64
	resources              *ResourceBudget
	resourceReservation    *resourceReservation
	ledgerPath             string
	requirePeerIdentity    bool
	keyring                map[string][]byte
	compatibilityDataKey   []byte
	receiverKeyring        *keyenvelope.PrivateKeyring
	receiverID             string
	requireKeyEnvelope     bool
	agentKeyring           *identity.Keyring
	agentReplay            *identity.ReplayVerifier
	requireAgentSignatures bool
	capabilityVerifier     *capability.Verifier
	requireCapabilities    bool
	spaceCheck             func(string, uint64) error
	publish                func(string, string) error
	erasureShardData       map[string]map[int]map[int][]byte
	reconstructedGroups    map[string]map[int]bool
	// Private reconstruction hooks let storage failures be exercised without
	// exhausting a real disk. Nil uses the current staging file directly.
	reconstructionWrite func(*os.File, []byte, int64) (int, error)
	reconstructionSync  func(*os.File) error
	// Private durability hooks preserve the real fsync/atomic-replace defaults
	// while allowing tests to fail and observe the receipt's commit boundary.
	outputSync  func(*os.File) error
	ledgerWrite func(string, receiverLedger) error
	// Asynchronous finalization state; see finalize.go. Guarded by mu except the
	// immutable context, hook and interval.
	asyncFinalize        bool
	finalizeRunning      bool
	finalMismatch        bool
	closing              bool
	recheckRunning       bool
	verifiedIdentity     os.FileInfo
	finalizeContext      context.Context
	stopBackgroundJobs   context.CancelFunc
	backgroundJobs       sync.WaitGroup
	finalRecheckInterval time.Duration
	finalizeHook         func(stage string)
}

type sessionState struct {
	manifest       *manifest.Manifest
	chunks         map[int]protocol.Chunk
	secret         []byte
	dataKey        []byte
	manifestDigest string
	lifecycle      string
	createdAt      time.Time
	updatedAt      time.Time
	expiresAt      time.Time
	chunkHashNS    int64
	chunkAuthNS    int64
	finalHashNS    int64
	cryptoComplete bool
}

type timedHasher struct {
	h           hash.Hash
	nanoseconds int64
}

func (t *timedHasher) Write(p []byte) (int, error) {
	started := time.Now()
	n, err := t.h.Write(p)
	t.nanoseconds += time.Since(started).Nanoseconds()
	return n, err
}

type UploadRequest struct {
	ContentProof               *protocol.AgentDeliveryClaim
	contentSourceAuthenticated bool
	observedPayloadHash        string
	FileID                     string
	FileVersion                string
	SessionID                  string
	ChunkIndex                 int
	Attempt                    int
	AgentID                    string
	AssignedAgent              string
	AssignmentSignature        string
	CapabilityToken            string
	Offset                     int64
	Size                       int64
	BLAKE3Hash                 string
	Nonce                      string
	HMACSignature              string
	PlaintextSize              int64
	PlaintextHash              string
	PayloadHash                string
	AEADNonce                  string
	MerkleProof                []protocol.MerkleProofNode
	AgentDeliveryClaim         *protocol.AgentDeliveryClaim
	GroupID                    int
	ShardIndex                 int
	ShardRole                  string
	DataShards                 int
	ParityShards               int
	OriginalGroupSize          int64
	OriginalShardSize          int64
	GroupHash                  string
	Data                       []byte
}

type UploadResponse struct {
	Status            protocol.ChunkResultStatus `json:"status"`
	ChunkIndex        int                        `json:"chunk_index"`
	Reason            string                     `json:"reason"`
	Receipt           *protocol.Receipt          `json:"receipt,omitempty"`
	FinalFileHash     string                     `json:"final_file_hash,omitempty"`
	FinalFileVerified bool                       `json:"final_file_verified"`
	FinalFileError    string                     `json:"final_file_error,omitempty"`
}

type SessionStatus struct {
	Version               int                           `json:"version"`
	SessionID             string                        `json:"session_id"`
	CompletedChunks       int                           `json:"completed_chunks"`
	TotalChunks           int                           `json:"total_chunks"`
	ExpectedFinalFileHash string                        `json:"expected_final_file_hash"`
	ActualFinalFileHash   string                        `json:"actual_final_file_hash,omitempty"`
	FinalFileVerified     bool                          `json:"final_file_verified"`
	FinalFileError        string                        `json:"final_file_error,omitempty"`
	Signature             string                        `json:"signature"`
	ManifestDigest        string                        `json:"manifest_digest"`
	Lifecycle             string                        `json:"lifecycle"`
	VerifiedChunks        []int                         `json:"verified_chunks"`
	CreatedAt             time.Time                     `json:"created_at"`
	UpdatedAt             time.Time                     `json:"updated_at"`
	ExpiresAt             time.Time                     `json:"expires_at"`
	SatisfiedChunks       []int                         `json:"satisfied_chunks,omitempty"`
	ErasureGroups         []protocol.ErasureGroupStatus `json:"erasure_groups,omitempty"`
	ChunkHashNS           int64                         `json:"chunk_hash_nanoseconds,omitempty"`
	ChunkAuthNS           int64                         `json:"chunk_auth_nanoseconds,omitempty"`
	FinalHashNS           int64                         `json:"final_hash_nanoseconds,omitempty"`
	CryptoTimingComplete  bool                          `json:"crypto_timing_complete"`
}

type StoreOptions struct {
	ResourceLimits         ResourceLimits
	ResourceBudget         *ResourceBudget
	History                *versionstore.Store
	HistoryRelativePath    string
	EvidenceSigningKey     ed25519.PrivateKey
	EvidenceKeyID          string
	RequireProvenanceV2    bool
	MaxChunkBytes          int64
	LedgerPath             string
	StagingPath            string
	RequirePeerIdentity    bool
	Keyring                map[string][]byte
	DataKey                []byte
	ReceiverPrivateKeyring *keyenvelope.PrivateKeyring
	ReceiverID             string
	RequireKeyEnvelope     bool
	Retention              time.Duration
	AgentPublicKeyring     *identity.Keyring
	RequireAgentSignatures bool
	CapabilityVerifier     *capability.Verifier
	RequireCapabilities    bool
	// SpaceCheck overrides the platform disk preflight, primarily for fault
	// injection. Nil uses storageutil.CheckSpace.
	SpaceCheck func(string, uint64) error
	// AsyncFinalize opts a single-receiver session into background
	// finalization (finalize.go). Off by default; the formal flows keep the
	// synchronous final hash.
	AsyncFinalize bool
	Publish    func(string, string) error
}

func NewStore(outPath string, secret []byte, manifests ...*manifest.Manifest) (*Store, error) {
	return NewStoreWithOptions(outPath, secret, StoreOptions{MaxChunkBytes: 128 << 20}, manifests...)
}

func NewStoreWithOptions(outPath string, secret []byte, options StoreOptions, manifests ...*manifest.Manifest) (*Store, error) {
	if options.RequireProvenanceV2 && (len(options.EvidenceSigningKey) != ed25519.PrivateKeySize || options.EvidenceKeyID == "" || options.ReceiverID == "" || options.AgentPublicKeyring == nil || !options.RequireAgentSignatures) {
		return nil, errors.New("provenance-v2 Receiver requires Ed25519 receipt key, Receiver ID and strict Agent identity")
	}
	if options.RequireProvenanceV2 {
		for _, m := range manifests {
			if m == nil || m.FormatVersion < 2 || m.FormatVersion > 4 {
				return nil, errors.New("provenance-v2 Receiver supports manifest v2/v3/v4 only")
			}
		}
	}
	if len(secret) == 0 {
		return nil, errors.New("secret must not be empty")
	}
	if len(manifests) == 0 {
		return nil, ErrNoManifest
	}
	if options.MaxChunkBytes <= 0 {
		if options.MaxChunkBytes < 0 {
			return nil, errors.New("maximum chunk size must not be negative")
		}
		options.MaxChunkBytes = 128 << 20
	}
	if options.MaxChunkBytes > math.MaxInt64-(1<<20) {
		return nil, errors.New("maximum chunk size exceeds safe request bound")
	}
	resources := options.ResourceBudget
	if resources == nil {
		var resourceErr error
		resources, resourceErr = NewResourceBudget(options.ResourceLimits)
		if resourceErr != nil {
			return nil, resourceErr
		}
	} else if options.ResourceLimits != (ResourceLimits{}) {
		return nil, errors.New("use either ResourceBudget or ResourceLimits")
	}
	// Keep manifest quota bounds independent of caller-owned mutable slices.
	owned := make([]*manifest.Manifest, len(manifests))
	for i, m := range manifests {
		if m == nil {
			return nil, errors.New("manifest must not be nil")
		}
		encoded, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		owned[i] = new(manifest.Manifest)
		if err := json.Unmarshal(encoded, owned[i]); err != nil {
			return nil, err
		}
	}
	manifests = owned
	if options.LedgerPath == "" {
		options.LedgerPath = outPath + ".ledger.json"
	}
	if options.Retention <= 0 {
		options.Retention = 24 * time.Hour
	}
	if options.StagingPath == "" {
		options.StagingPath = outPath + ".partial"
	}
	finalAbs, err := filepath.Abs(outPath)
	if err != nil {
		return nil, err
	}
	stageAbs, err := filepath.Abs(options.StagingPath)
	if err != nil {
		return nil, err
	}
	if samePath(finalAbs, stageAbs) || !samePath(filepath.Dir(finalAbs), filepath.Dir(stageAbs)) {
		return nil, errors.New("receiver staging path must be a separate file in the output directory")
	}
	if err := requireDistinctPaths(outPath, options.StagingPath, options.LedgerPath); err != nil {
		return nil, err
	}
	if options.SpaceCheck == nil {
		options.SpaceCheck = storageutil.CheckSpace
	}
	if options.Publish == nil {
		options.Publish = storageutil.AtomicReplace
	}

	store := &Store{
		evidenceSigningKey: append(ed25519.PrivateKey(nil), options.EvidenceSigningKey...), evidenceKeyID: options.EvidenceKeyID, requireProvenanceV2: options.RequireProvenanceV2,
		outPath:                outPath,
		partialPath:            options.StagingPath,
		staged:                 true,
		secret:                 append([]byte(nil), secret...),
		sessions:               make(map[string]*sessionState, len(manifests)),
		completed:              make(map[string]map[int]protocol.Chunk, len(manifests)),
		usedNonce:              make(map[string]map[string]struct{}, len(manifests)),
		finalHash:              make(map[string]string, len(manifests)),
		finalVerified:          make(map[string]bool, len(manifests)),
		finalError:             make(map[string]string, len(manifests)),
		maxChunkBytes:          options.MaxChunkBytes,
		resources:              resources,
		ledgerPath:             options.LedgerPath,
		requirePeerIdentity:    options.RequirePeerIdentity,
		keyring:                options.Keyring,
		compatibilityDataKey:   append([]byte(nil), options.DataKey...),
		receiverKeyring:        options.ReceiverPrivateKeyring,
		receiverID:             options.ReceiverID,
		requireKeyEnvelope:     options.RequireKeyEnvelope,
		agentKeyring:           options.AgentPublicKeyring,
		agentReplay:            identity.NewReplayVerifier(2*time.Minute, 100_000),
		requireAgentSignatures: options.RequireAgentSignatures,
		capabilityVerifier:     options.CapabilityVerifier,
		requireCapabilities:    options.RequireCapabilities,
		spaceCheck:             options.SpaceCheck,
		publish:                options.Publish,
		erasureShardData:       make(map[string]map[int]map[int][]byte, len(manifests)),
		reconstructedGroups:    make(map[string]map[int]bool, len(manifests)),
		asyncFinalize:          usesAsyncFinalize(manifests, options),
		finalRecheckInterval:   defaultFinalRecheckInterval,
	}
	store.finalizeContext, store.stopBackgroundJobs = context.WithCancel(context.Background())

	var planned, maxStream uint64
	for _, m := range manifests {
		if _, duplicate := store.sessions[m.SessionID]; duplicate {
			return nil, errors.New("duplicate receiver manifest session")
		}
		base, stream, e := manifestResources(m, resources.limits.MaxTransferBytes, options.MaxChunkBytes)
		if e != nil {
			return nil, e
		}
		planned, e = addResourceBytes(planned, base)
		if e != nil {
			return nil, e
		}
		if stream > maxStream {
			maxStream = stream
		}
		if m.TotalFileSize > store.maxStagingBytes {
			store.maxStagingBytes = m.TotalFileSize
		}
		store.stagingReservation, e = addResourceBytes(store.stagingReservation, uint64(m.TotalFileSize))
		if e != nil {
			return nil, e
		}
		if err := store.addManifestWithRetention(m, options.Retention); err != nil {
			return nil, err
		}
	}
	if options.History != nil {
		if !options.History.IndependentFrom(secret) {
			return nil, errors.New("history key must be independent of the transfer secret")
		}
		if len(manifests) != 1 {
			return nil, errors.New("version history requires one manifest per target Store")
		}
		rel, e := options.History.RelativePath(outPath)
		if e != nil {
			return nil, e
		}
		if options.HistoryRelativePath != "" && options.HistoryRelativePath != rel {
			return nil, versionstore.ErrConflict
		}
		if options.ReceiverID != "" && options.ReceiverID != options.History.ReceiverID() {
			return nil, errors.New("history Receiver identity mismatch")
		}
		store.history, store.historyRel = options.History, rel
	}
	if err = storageutil.CheckTrustedPath(outPath); err != nil {
		return nil, err
	}
	metadata, err := estimateLedgerBytes(manifests...)
	if err != nil || metadata > uint64(math.MaxInt64/3) {
		return nil, ErrTemporaryLimit
	}
	store.maxLedgerBytes = int64(metadata)
	planned, err = addResourceBytes(planned, 3*metadata)
	if err != nil {
		return nil, err
	}
	extra, err := store.existingResourceExtras()
	if err != nil {
		return nil, err
	}
	planned, err = addResourceBytes(planned, extra)
	if err != nil {
		return nil, err
	}
	store.resourceReservation, err = resources.reserve(outPath, planned, maxStream)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			store.finishResources()
			_ = store.writer.Close()
		}
	}()
	store.writer, err = storageutil.AcquireWriterLock(outPath)
	if err != nil {
		return nil, err
	}
	store.out, store.staged, err = store.openStagingFile()
	if err != nil {
		return nil, err
	}
	if !store.staged {
		resources.published(store.resourceReservation, store.stagingReservation)
		store.stagingReservation = 0
	}
	if err := store.restoreLedger(); err != nil {
		_ = store.out.Close()
		return nil, err
	}
	if err := store.persistLedgerLocked(); err != nil {
		_ = store.out.Close()
		return nil, err
	}
	if err := store.checkRemainingSpace(); err != nil {
		_ = store.out.Close()
		return nil, err
	}
	for _, m := range manifests {
		if m.TotalChunks == 0 && !store.finalVerified[m.SessionID] {
			if err := store.verifyFinalFileLocked(m.SessionID, m); err != nil {
				_ = store.out.Close()
				return nil, err
			}
		}
	}
	if err := store.persistLedgerLocked(); err != nil {
		_ = store.out.Close()
		return nil, err
	}

	ready = true
	return store, nil
}

func (s *Store) Close() error {
	// Background finalization uses the output handle; stop it before closing.
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	s.stopBackgroundJobs()
	s.backgroundJobs.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	err := s.persistLedgerLocked()
	s.closed = true
	s.finishResources()
	var closeErr error
	if s.out != nil {
		closeErr = s.out.Close()
	}
	_ = s.writer.Close()
	s.writer = nil
	if err != nil {
		return err
	}
	return closeErr
}

func (s *Store) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", handleHealth)
	mux.HandleFunc("POST /upload-chunk", s.handleUploadChunk)
	mux.HandleFunc("GET /status", s.handleStatus)
	return mux
}

func (s *Store) VerifyAndWrite(req UploadRequest) UploadResponse {
	if req.Attempt <= 0 || req.AgentID == "" {
		return s.rejectedUnlocked(req, protocol.RejectMalformed)
	}
	if req.ChunkIndex < 0 {
		return s.rejectedUnlocked(req, protocol.RejectWrongIndex)
	}
	if req.Offset < 0 {
		return s.rejectedUnlocked(req, protocol.RejectWrongOffset)
	}
	if req.Size <= 0 || req.Size > s.maxChunkBytes {
		return s.rejectedUnlocked(req, protocol.RejectWrongSize)
	}
	release, err := s.resources.beginWrite(filepath.Dir(s.outPath), 0, s.spaceCheck)
	if err != nil {
		recordResourceRefusal(err)
		return s.rejectedUnlocked(req, protocol.RejectWriteFailed)
	}
	defer release()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.superseded {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if !s.staged {
		if err := s.checkCurrentLocked(); err != nil {
			return s.rejected(req, protocol.RejectWriteFailed)
		}
	}
	if s.requireProvenanceV2 && (req.ContentProof == nil || req.ContentProof.ProtocolVersion != 3) {
		return s.rejected(req, protocol.RejectAgentIdentity)
	}

	session, ok := s.sessions[req.SessionID]
	if !ok {
		return s.rejected(req, protocol.RejectUnknownSession)
	}
	// This compatibility path does not collect the streaming crypto timers.
	if req.ContentProof != nil {
		s.verifyContentSource(&req, transfercrypto.BLAKE3Hex(req.Data))
		if !req.contentSourceAuthenticated {
			return s.rejected(req, protocol.RejectAgentIdentity)
		}
	}
	session.cryptoComplete = false
	if !session.expiresAt.IsZero() && time.Now().After(session.expiresAt) {
		s.expireSessionLocked(req.SessionID)
		return s.rejected(req, protocol.RejectSessionExpired)
	}
	if !s.validAssignment(req) {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	if err := s.verifyAgentDeliveryClaim(req, session, time.Now().UTC()); err != nil {
		return s.rejected(req, protocol.RejectAgentIdentity)
	}
	if err := s.verifyCapability(req, session, time.Now().UTC()); err != nil {
		return s.rejected(req, protocol.RejectCapability)
	}
	if session.manifest.FormatVersion >= 3 {
		return s.verifyV3Locked(req, req.Data, session)
	}

	fields := transfercrypto.ChunkAuthFields{
		FileID:      req.FileID,
		FileVersion: req.FileVersion,
		SessionID:   req.SessionID,
		Index:       req.ChunkIndex,
		Offset:      req.Offset,
		Size:        req.Size,
		Hash:        req.BLAKE3Hash,
		Nonce:       req.Nonce,
	}
	if !transfercrypto.VerifyChunkSignature(s.sessionSecret(req.SessionID), fields, req.HMACSignature) {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}

	expected, ok := session.chunks[req.ChunkIndex]
	if !ok {
		return s.rejected(req, protocol.RejectWrongIndex)
	}

	if completed, ok := s.completed[req.SessionID][req.ChunkIndex]; ok {
		if int64(len(req.Data)) != req.Size {
			return s.rejected(req, protocol.RejectWrongSize)
		}
		if !transfercrypto.VerifyBLAKE3Hex(req.Data, req.BLAKE3Hash) {
			return s.rejected(req, protocol.RejectHashMismatch)
		}
		if sameChunkMetadata(completed, req) {
			if !s.asyncFinalize && len(s.completed[req.SessionID]) == session.manifest.TotalChunks && !s.finalVerified[req.SessionID] {
				if err := s.verifyFinalFileLocked(req.SessionID, session.manifest); err != nil {
					return s.rejected(req, finalFileRejection(err))
				}
			}
			return s.accepted(req)
		}
		return s.rejected(req, protocol.RejectReplayNonce)
	}

	if _, ok := s.usedNonce[req.SessionID][req.Nonce]; ok {
		return s.rejected(req, protocol.RejectReplayNonce)
	}

	if req.FileVersion != session.manifest.FileVersion {
		return s.rejected(req, protocol.RejectWrongFileVersion)
	}
	if req.FileID != session.manifest.FileID || req.Nonce != expected.Nonce {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	if req.Offset != expected.Offset {
		return s.rejected(req, protocol.RejectWrongOffset)
	}
	if req.Size != expected.Size {
		return s.rejected(req, protocol.RejectWrongSize)
	}
	if req.BLAKE3Hash != expected.BLAKE3Hash {
		return s.rejected(req, protocol.RejectHashMismatch)
	}

	if int64(len(req.Data)) != req.Size {
		return s.rejected(req, protocol.RejectWrongSize)
	}
	if !transfercrypto.VerifyBLAKE3Hex(req.Data, req.BLAKE3Hash) {
		return s.rejected(req, protocol.RejectHashMismatch)
	}

	if err := s.checkRemainingSpace(); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if _, err := s.out.WriteAt(req.Data, req.Offset); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}

	s.usedNonce[req.SessionID][req.Nonce] = struct{}{}
	s.completed[req.SessionID][req.ChunkIndex] = expected
	s.markSessionProgressLocked(req.SessionID)
	if !s.asyncFinalize && len(s.completed[req.SessionID]) == session.manifest.TotalChunks {
		if err := s.verifyFinalFileLocked(req.SessionID, session.manifest); err != nil {
			_ = s.persistLedgerLocked()
			return s.rejected(req, finalFileRejection(err))
		}
	}
	return s.accepted(req)
}

func (s *Store) VerifyAndWriteStream(req UploadRequest, data io.Reader) UploadResponse {
	if s.requireProvenanceV2 && (req.ContentProof == nil || req.ContentProof.ProtocolVersion != 3) {
		return s.rejectedUnlocked(req, protocol.RejectAgentIdentity)
	}
	if req.Attempt <= 0 || req.AgentID == "" {
		return s.rejectedUnlocked(req, protocol.RejectMalformed)
	}
	if req.ChunkIndex < 0 || req.Offset < 0 || req.Size <= 0 || req.Size > s.maxChunkBytes {
		return s.rejectedUnlocked(req, protocol.RejectWrongSize)
	}
	s.mu.Lock()
	if s.closed || s.superseded {
		response := s.rejected(req, protocol.RejectWriteFailed)
		s.mu.Unlock()
		return response
	}
	if s.sessions[req.SessionID] == nil {
		response := s.rejected(req, protocol.RejectUnknownSession)
		s.mu.Unlock()
		return response
	}
	s.mu.Unlock()
	release, err := s.resources.beginWrite(filepath.Dir(s.outPath), uint64(req.Size)+1, s.spaceCheck)
	if err != nil {
		recordResourceRefusal(err)
		return s.rejectedUnlocked(req, protocol.RejectWriteFailed)
	}
	defer func() {
		release()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			s.finishResources()
		}
	}()
	tmp, err := os.CreateTemp(filepath.Dir(s.outPath), s.streamTemporaryPrefix()+"*")
	if err != nil {
		return s.rejectedUnlocked(req, protocol.RejectWriteFailed)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	defer tmp.Close()
	hasher := blake3.New()
	timed := &timedHasher{h: hasher}
	written, err := io.Copy(io.MultiWriter(tmp, timed), io.LimitReader(data, req.Size+1))
	if err != nil || written != req.Size {
		s.recordChunkHashTime(req.SessionID, timed.nanoseconds)
		return s.rejectedUnlocked(req, protocol.RejectWrongSize)
	}
	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if req.ContentProof != nil {
		s.mu.Lock()
		s.verifyContentSource(&req, actualHash)
		if !req.contentSourceAuthenticated {
			response := s.rejected(req, protocol.RejectAgentIdentity)
			s.mu.Unlock()
			return response
		}
		s.mu.Unlock()
	}
	if actualHash != req.BLAKE3Hash {
		s.recordChunkHashTime(req.SessionID, timed.nanoseconds)
		return s.rejectedUnlocked(req, protocol.RejectHashMismatch)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return s.rejectedUnlocked(req, protocol.RejectWriteFailed)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[req.SessionID]
	if s.closed || s.superseded {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if !s.staged {
		if err := s.checkCurrentLocked(); err != nil {
			return s.rejected(req, protocol.RejectWriteFailed)
		}
	}
	if !ok {
		return s.rejected(req, protocol.RejectUnknownSession)
	}
	session.chunkHashNS += timed.nanoseconds
	if !session.expiresAt.IsZero() && time.Now().After(session.expiresAt) {
		s.expireSessionLocked(req.SessionID)
		return s.rejected(req, protocol.RejectSessionExpired)
	}
	if !s.validAssignment(req) {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	if err := s.verifyAgentDeliveryClaim(req, session, time.Now().UTC()); err != nil {
		return s.rejected(req, protocol.RejectAgentIdentity)
	}
	if err := s.verifyCapability(req, session, time.Now().UTC()); err != nil {
		return s.rejected(req, protocol.RejectCapability)
	}
	if session.manifest.FormatVersion >= 3 {
		payload, readErr := io.ReadAll(tmp)
		if readErr != nil {
			return s.rejected(req, protocol.RejectWriteFailed)
		}
		return s.verifyV3Locked(req, payload, session)
	}
	fields := transfercrypto.ChunkAuthFields{FileID: req.FileID, FileVersion: req.FileVersion, SessionID: req.SessionID, Index: req.ChunkIndex, Offset: req.Offset, Size: req.Size, Hash: req.BLAKE3Hash, Nonce: req.Nonce}
	authStarted := time.Now()
	validSignature := transfercrypto.VerifyChunkSignature(s.sessionSecret(req.SessionID), fields, req.HMACSignature)
	session.chunkAuthNS += time.Since(authStarted).Nanoseconds()
	if !validSignature {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	expected, ok := session.chunks[req.ChunkIndex]
	if !ok {
		return s.rejected(req, protocol.RejectWrongIndex)
	}
	if completed, ok := s.completed[req.SessionID][req.ChunkIndex]; ok {
		if sameChunkMetadata(completed, req) {
			if !s.asyncFinalize && len(s.completed[req.SessionID]) == session.manifest.TotalChunks && !s.finalVerified[req.SessionID] {
				if err := s.verifyFinalFileLocked(req.SessionID, session.manifest); err != nil {
					return s.rejected(req, finalFileRejection(err))
				}
			}
			return s.accepted(req)
		}
		return s.rejected(req, protocol.RejectReplayNonce)
	}
	if _, used := s.usedNonce[req.SessionID][req.Nonce]; used {
		return s.rejected(req, protocol.RejectReplayNonce)
	}
	if req.FileVersion != session.manifest.FileVersion {
		return s.rejected(req, protocol.RejectWrongFileVersion)
	}
	if req.FileID != session.manifest.FileID || req.Nonce != expected.Nonce {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	if req.Offset != expected.Offset {
		return s.rejected(req, protocol.RejectWrongOffset)
	}
	if req.Size != expected.Size {
		return s.rejected(req, protocol.RejectWrongSize)
	}
	if req.BLAKE3Hash != expected.BLAKE3Hash {
		return s.rejected(req, protocol.RejectHashMismatch)
	}
	if err := s.checkRemainingSpace(); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if _, err := io.Copy(io.NewOffsetWriter(s.out, req.Offset), tmp); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	s.usedNonce[req.SessionID][req.Nonce] = struct{}{}
	s.completed[req.SessionID][req.ChunkIndex] = expected
	s.markSessionProgressLocked(req.SessionID)
	if !s.asyncFinalize && len(s.completed[req.SessionID]) == session.manifest.TotalChunks {
		if err := s.verifyFinalFileLocked(req.SessionID, session.manifest); err != nil {
			_ = s.persistLedgerLocked()
			return s.rejected(req, finalFileRejection(err))
		}
	}
	return s.accepted(req)
}

func (s *Store) recordChunkHashTime(sessionID string, nanoseconds int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if session := s.sessions[sessionID]; session != nil {
		session.chunkHashNS += nanoseconds
	}
}

func (s *Store) verifyV3Locked(req UploadRequest, payload []byte, session *sessionState) UploadResponse {
	m := session.manifest
	expected, ok := session.chunks[req.ChunkIndex]
	if !ok {
		return s.rejected(req, protocol.RejectWrongIndex)
	}
	if req.FileID != m.FileID || req.FileVersion != m.FileVersion {
		return s.rejected(req, protocol.RejectManifestMismatch)
	}
	if req.Offset != expected.Offset {
		return s.rejected(req, protocol.RejectWrongOffset)
	}
	if req.Size != expected.Size || int64(len(payload)) != req.Size {
		return s.rejected(req, protocol.RejectWrongSize)
	}
	if req.Nonce != expected.Nonce || req.AEADNonce != expected.AEADNonce {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	// In root-only mode the task signature authenticates topology and nonces;
	// payload hashes are authenticated by the Merkle proof instead.
	authChunk := protocol.Chunk{Index: req.ChunkIndex, Offset: req.Offset, Size: req.Size, BLAKE3Hash: req.BLAKE3Hash, Nonce: req.Nonce, HMACSignature: req.HMACSignature, PlaintextSize: req.PlaintextSize, PlaintextHash: req.PlaintextHash, PayloadHash: req.PayloadHash, AEADNonce: req.AEADNonce, GroupID: req.GroupID, ShardIndex: req.ShardIndex, ShardRole: req.ShardRole, DataShards: req.DataShards, ParityShards: req.ParityShards, OriginalGroupSize: req.OriginalGroupSize, OriginalShardSize: req.OriginalShardSize, GroupHash: req.GroupHash}
	if m.VerificationMode == manifest.VerificationMerkleRoot {
		authChunk.BLAKE3Hash, authChunk.PlaintextHash, authChunk.PayloadHash = "", "", ""
	}
	if !transfercrypto.VerifyChunkSignature(session.secret, manifest.ChunkAuthFields(m, authChunk), req.HMACSignature) {
		return s.rejected(req, protocol.RejectInvalidHMAC)
	}
	if req.PlaintextSize != expected.PlaintextSize || req.PayloadHash == "" || req.PlaintextHash == "" || req.BLAKE3Hash != req.PayloadHash {
		return s.rejected(req, protocol.RejectMalformed)
	}
	verifiedChunk := protocol.Chunk{Index: req.ChunkIndex, Offset: req.Offset, Size: req.Size, BLAKE3Hash: req.PayloadHash, PayloadHash: req.PayloadHash, PlaintextSize: req.PlaintextSize, PlaintextHash: req.PlaintextHash, Nonce: req.Nonce, AEADNonce: req.AEADNonce, HMACSignature: req.HMACSignature, MerkleProof: req.MerkleProof, GroupID: req.GroupID, ShardIndex: req.ShardIndex, ShardRole: req.ShardRole, DataShards: req.DataShards, ParityShards: req.ParityShards, OriginalGroupSize: req.OriginalGroupSize, OriginalShardSize: req.OriginalShardSize, GroupHash: req.GroupHash}
	if m.VerificationMode == manifest.VerificationFullList {
		if req.PayloadHash != expected.PayloadHash || req.PlaintextHash != expected.PlaintextHash {
			return s.rejected(req, protocol.RejectHashMismatch)
		}
	} else if !manifest.VerifyMerkleProofV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, m.MerkleRoot, verifiedChunk, req.MerkleProof) {
		return s.rejected(req, protocol.RejectMerkleProof)
	}
	if !transfercrypto.VerifyBLAKE3Hex(payload, req.PayloadHash) {
		return s.rejected(req, protocol.RejectHashMismatch)
	}
	if completed, exists := s.completed[req.SessionID][req.ChunkIndex]; exists {
		if sameChunkMetadata(completed, req) {
			return s.accepted(req)
		}
		return s.rejected(req, protocol.RejectReplayNonce)
	}
	if _, used := s.usedNonce[req.SessionID][req.Nonce]; used {
		return s.rejected(req, protocol.RejectReplayNonce)
	}
	plaintext := payload
	if m.Encryption.Enabled {
		if len(session.dataKey) != transfercrypto.DataKeySize {
			return s.rejected(req, protocol.RejectAEADFailure)
		}
		nonce, err := base64.RawURLEncoding.DecodeString(req.AEADNonce)
		if err != nil {
			return s.rejected(req, protocol.RejectAEADFailure)
		}
		aad := transfercrypto.ChunkAADFields{ManifestID: m.ManifestID, SessionID: m.SessionID, FileID: m.FileID, FileVersion: m.FileVersion, ChunkIndex: req.ChunkIndex, Offset: req.Offset, PlaintextSize: req.PlaintextSize}
		if m.StorageProfile == manifest.StorageProfileErasureCoded {
			aad.StorageProfile = m.StorageProfile
			aad.GroupID = req.GroupID
			aad.ShardIndex = req.ShardIndex
			aad.ShardRole = req.ShardRole
			aad.DataShards = req.DataShards
			aad.ParityShards = req.ParityShards
			aad.OriginalGroupSize = req.OriginalGroupSize
			aad.OriginalShardSize = req.OriginalShardSize
			aad.GroupHash = req.GroupHash
		}
		plaintext, err = transfercrypto.DecryptChunk(session.dataKey, nonce, payload, aad)
		if err != nil {
			return s.rejected(req, protocol.RejectAEADFailure)
		}
	}
	if int64(len(plaintext)) != req.PlaintextSize || !transfercrypto.VerifyBLAKE3Hex(plaintext, req.PlaintextHash) {
		return s.rejected(req, protocol.RejectHashMismatch)
	}
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		return s.acceptErasureShardLocked(req, verifiedChunk, plaintext, session)
	}
	if err := s.checkRemainingSpace(); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if _, err := s.out.WriteAt(plaintext, req.Offset); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	if err := s.syncOutputLocked(); err != nil {
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	s.usedNonce[req.SessionID][req.Nonce] = struct{}{}
	s.completed[req.SessionID][req.ChunkIndex] = verifiedChunk
	s.markSessionProgressLocked(req.SessionID)
	if !s.asyncFinalize && len(s.completed[req.SessionID]) == m.TotalChunks {
		if err := s.verifyFinalFileLocked(req.SessionID, m); err != nil {
			_ = s.persistLedgerLocked()
			return s.rejected(req, finalFileRejection(err))
		}
	}
	return s.acceptedWithSyncedPayloadLocked(req)
}

func (s *Store) markSessionProgressLocked(sessionID string) {
	if session := s.sessions[sessionID]; session != nil {
		session.updatedAt = time.Now().UTC()
		session.lifecycle = "active"
		if len(s.completed[sessionID]) == session.manifest.TotalChunks {
			session.lifecycle = "completed"
		} else if session.manifest.StorageProfile == manifest.StorageProfileErasureCoded &&
			s.finalVerified[sessionID] &&
			allErasureGroupsReconstructed(session.manifest, s.reconstructedGroups[sessionID]) {
			session.lifecycle = "completed"
		}
	}
}

func (s *Store) expireSessionLocked(sessionID string) {
	if session := s.sessions[sessionID]; session != nil && session.lifecycle != "expired" {
		session.lifecycle = "expired"
		session.updatedAt = time.Now().UTC()
		s.completed[sessionID] = make(map[int]protocol.Chunk)
		s.usedNonce[sessionID] = make(map[string]struct{})
		delete(s.finalHash, sessionID)
		delete(s.finalVerified, sessionID)
		delete(s.finalError, sessionID)
		_ = s.persistLedgerLocked()
	}
}

func (s *Store) verifyFinalFileLocked(sessionID string, m *manifest.Manifest) error {
	if s.superseded || s.closed {
		return ErrSuperseded
	}
	if !s.staged && s.publishedInfo != nil {
		if err := s.checkCurrentLocked(); err != nil {
			return err
		}
	}
	if s.staged {
		if err := s.checkRemainingSpace(); err != nil {
			s.finalError[sessionID] = err.Error()
			return err
		}
		if err := s.out.Truncate(m.TotalFileSize); err != nil {
			s.finalError[sessionID] = err.Error()
			return err
		}
		if err := s.syncOutputLocked(); err != nil {
			s.finalError[sessionID] = err.Error()
			return err
		}
	} else if s.publishPending {
		if err := storageutil.SyncDirectory(filepath.Dir(s.outPath)); err != nil {
			s.finalError[sessionID] = err.Error()
			return err
		}
		s.publishPending = false
	}
	hasher := blake3.New()
	timed := &timedHasher{h: hasher}
	_, err := io.Copy(timed, io.NewSectionReader(s.out, 0, m.TotalFileSize))
	if session := s.sessions[sessionID]; session != nil {
		session.finalHashNS += timed.nanoseconds
	}
	if err != nil {
		s.finalError[sessionID] = err.Error()
		return err
	}
	if err := s.publishFinalLocked(sessionID, m, hex.EncodeToString(hasher.Sum(nil))); err != nil {
		return err
	}
	s.markFinalVerifiedLocked(sessionID)
	return nil
}

// publishFinalLocked compares a completed staging hash with the manifest and
// publishes the file. It does not mark the session verified.
func (s *Store) publishFinalLocked(sessionID string, m *manifest.Manifest, actual string) error {
	s.finalHash[sessionID] = actual
	if actual != m.FinalFileHash {
		s.finalVerified[sessionID] = false
		err := fmt.Errorf("%w: got %s want %s", ErrFinalFileHashMismatch, actual, m.FinalFileHash)
		s.finalError[sessionID] = err.Error()
		return err
	}
	// A verified file becomes visible only after publishing the same-directory
	// staging file. Closing it also permits Windows replacement without deleting
	// the previously published destination.
	if s.staged {
		if err := s.checkLedgerSpace(uint64(s.maxLedgerBytes)); err != nil {
			s.finalError[sessionID] = err.Error()
			return err
		}
		if err := s.out.Close(); err != nil {
			s.finalError[sessionID] = err.Error()
			return err
		}
		var publishErr error
		if s.history != nil {
			v, e := s.history.Publish(context.Background(), s.historyRel, s.partialPath, historyMetadata(m), s.writer)
			publishErr = e
			if e == nil {
				s.historyGeneration = v.Generation
			}
		} else {
			publishErr = s.publish(s.partialPath, s.outPath)
		}
		if err := publishErr; err != nil {
			// Unix directory fsync can fail after rename has already published.
			// Keep that file read-only and retry durability before claiming success.
			if reopened, openErr := os.OpenFile(s.partialPath, os.O_RDWR, 0o600); openErr == nil {
				s.out = reopened
			} else if errors.Is(openErr, os.ErrNotExist) {
				if published, finalErr := storageutil.OpenShared(s.outPath); finalErr == nil {
					s.out, s.staged, s.publishPending = published, false, true
				}
			}
			s.finalError[sessionID] = err.Error()
			return err
		}
		s.staged = false
		s.resources.published(s.resourceReservation, s.stagingReservation)
		s.stagingReservation = 0
		var openErr error
		published, openErr := storageutil.OpenShared(s.outPath)
		if openErr != nil {
			s.finalError[sessionID] = openErr.Error()
			return openErr
		}
		s.out = published
	}
	if s.history != nil && s.historyGeneration == 0 {
		v, e := s.history.Publish(context.Background(), s.historyRel, s.partialPath, historyMetadata(m), s.writer)
		if errors.Is(e, os.ErrNotExist) {
			v, e = s.history.ObserveCurrentWithLease(context.Background(), s.historyRel, historyMetadata(m), s.writer)
		}
		if e != nil {
			s.finalVerified[sessionID] = false
			s.finalError[sessionID] = e.Error()
			return e
		}
		s.historyGeneration = v.Generation
	}
	if s.publishedInfo == nil {
		info, e := s.out.Stat()
		if e != nil {
			return e
		}
		s.publishedInfo = info
	}
	return nil
}

func (s *Store) markFinalVerifiedLocked(sessionID string) {
	s.finalVerified[sessionID] = true
	if session := s.sessions[sessionID]; session != nil {
		session.lifecycle = "completed"
		session.updatedAt = time.Now().UTC()
	}
	delete(s.finalError, sessionID)
}

func (s *Store) SessionStatus(sessionID string) (SessionStatus, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[sessionID]
	if !ok {
		return SessionStatus{}, false
	}
	if !s.staged && !s.closed {
		if err := s.checkCurrentLocked(); err != nil {
			s.finalVerified[sessionID] = false
			s.finalError[sessionID] = err.Error()
		}
	}
	if !session.expiresAt.IsZero() && time.Now().After(session.expiresAt) {
		s.expireSessionLocked(sessionID)
	}
	var reconstructionErr error
	if !s.closed && !s.superseded && session.lifecycle != "expired" && !s.finalVerified[sessionID] && session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
		changed, err := s.retryErasureGroupsLocked(sessionID, session.manifest)
		reconstructionErr = err
		if changed {
			s.markSessionProgressLocked(sessionID)
			if persistErr := s.persistLedgerLocked(); persistErr != nil {
				reconstructionErr = persistErr
			}
		}
		if reconstructionErr != nil {
			s.finalVerified[sessionID] = false
			s.finalError[sessionID] = reconstructionErr.Error()
		} else if changed {
			delete(s.finalError, sessionID)
		}
	}
	// All payloads may be durable while publication or the final ledger update
	// is still pending. A coordinator can restart independently and therefore
	// must not need to replay verified chunks merely to finish that local work.
	if s.asyncFinalize {
		s.startFinalizeLocked(sessionID, session)
	} else if !s.closed && !s.superseded && session.lifecycle != "expired" && reconstructionErr == nil && !s.finalVerified[sessionID] && s.readyForFinalFileLocked(sessionID, session.manifest) {
		if err := s.verifyFinalFileLocked(sessionID, session.manifest); err != nil {
			s.finalVerified[sessionID] = false
			s.finalError[sessionID] = err.Error()
		} else if err := s.persistLedgerLocked(); err != nil {
			s.finalVerified[sessionID] = false
			s.finalError[sessionID] = err.Error()
		}
	}
	status := SessionStatus{
		Version:               5,
		SessionID:             sessionID,
		CompletedChunks:       len(s.completed[sessionID]),
		TotalChunks:           session.manifest.TotalChunks,
		ExpectedFinalFileHash: session.manifest.FinalFileHash,
		ActualFinalFileHash:   s.finalHash[sessionID],
		FinalFileVerified:     s.finalVerified[sessionID] && (!s.asyncFinalize || s.verifiedIdentity != nil),
		FinalFileError:        s.finalError[sessionID],
		ManifestDigest:        session.manifestDigest,
		Lifecycle:             session.lifecycle,
		CreatedAt:             session.createdAt,
		UpdatedAt:             session.updatedAt,
		ExpiresAt:             session.expiresAt,
		ChunkHashNS:           session.chunkHashNS,
		ChunkAuthNS:           session.chunkAuthNS,
		FinalHashNS:           session.finalHashNS,
		CryptoTimingComplete:  session.cryptoComplete,
	}
	for index := range s.completed[sessionID] {
		status.VerifiedChunks = append(status.VerifiedChunks, index)
	}
	status.SatisfiedChunks = append(status.SatisfiedChunks, status.VerifiedChunks...)
	if session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
		status.Version = 4
		status.SatisfiedChunks = nil
		seenGroups := make(map[int]bool)
		for _, chunk := range session.manifest.Chunks {
			if s.reconstructedGroups[sessionID][chunk.GroupID] {
				status.SatisfiedChunks = append(status.SatisfiedChunks, chunk.Index)
			}
			if !seenGroups[chunk.GroupID] {
				seenGroups[chunk.GroupID] = true
				status.ErasureGroups = append(status.ErasureGroups, protocol.ErasureGroupStatus{GroupID: chunk.GroupID, VerifiedShards: len(s.erasureShardData[sessionID][chunk.GroupID]), RequiredShards: chunk.DataShards, TotalShards: chunk.DataShards + chunk.ParityShards, Reconstructed: s.reconstructedGroups[sessionID][chunk.GroupID]})
			}
		}
		status.CompletedChunks = len(status.SatisfiedChunks)
	}
	if session.manifest.FormatVersion >= 3 && session.manifest.StorageProfile != manifest.StorageProfileErasureCoded {
		status.Version = 3
	}
	sort.Ints(status.VerifiedChunks)
	sort.Ints(status.SatisfiedChunks)
	sort.Slice(status.ErasureGroups, func(i, j int) bool { return status.ErasureGroups[i].GroupID < status.ErasureGroups[j].GroupID })
	status.Signature = transfercrypto.SignStatus(session.secret, status.AuthFields())
	return status, true
}

func (status SessionStatus) AuthFields() transfercrypto.StatusAuthFields {
	return transfercrypto.StatusAuthFields{Version: status.Version, SessionID: status.SessionID, CompletedChunks: status.CompletedChunks, TotalChunks: status.TotalChunks, ExpectedFinalHash: status.ExpectedFinalFileHash, ActualFinalHash: status.ActualFinalFileHash, FinalVerified: status.FinalFileVerified, ManifestDigest: status.ManifestDigest, Lifecycle: status.Lifecycle, VerifiedChunks: status.VerifiedChunks, SatisfiedChunks: status.SatisfiedChunks, ErasureGroups: status.ErasureGroups, ExpiresAt: status.ExpiresAt, ChunkHashNS: status.ChunkHashNS, ChunkAuthNS: status.ChunkAuthNS, FinalHashNS: status.FinalHashNS, CryptoTimingComplete: status.CryptoTimingComplete}
}

func (s *Store) addManifest(m *manifest.Manifest) error {
	return s.addManifestWithRetention(m, 24*time.Hour)
}

func (s *Store) addManifestWithRetention(m *manifest.Manifest, retention time.Duration) error {
	if m == nil {
		return errors.New("manifest must not be nil")
	}
	if m.SessionID == "" {
		return errors.New("manifest session_id must not be empty")
	}
	if m.FileVersion == "" {
		return errors.New("manifest file_version must not be empty")
	}
	if m.TotalChunks != len(m.Chunks) {
		return fmt.Errorf("manifest total_chunks=%d does not match chunks=%d", m.TotalChunks, len(m.Chunks))
	}
	if m.FormatVersion != 2 && m.FormatVersion != manifest.FormatVersion3 && m.FormatVersion != manifest.FormatVersion4 {
		return fmt.Errorf("unsupported manifest format version %d", m.FormatVersion)
	}
	manifestSecret, err := s.manifestSecret(m.KeyID)
	if err != nil {
		return err
	}
	if m.FormatVersion == 2 {
		if m.DigestAlgorithm != "BLAKE3-256" {
			return fmt.Errorf("unsupported digest algorithm %q", m.DigestAlgorithm)
		}
		root, err := manifest.MerkleRoot(m.Chunks)
		if err != nil || root != m.MerkleRoot {
			return errors.New("manifest Merkle root mismatch")
		}
		if !transfercrypto.VerifyManifestSignature(manifestSecret, manifest.AuthFields(m), m.ManifestSignature) {
			return errors.New("invalid manifest signature")
		}
	}
	if m.FormatVersion >= 3 {
		if !transfercrypto.VerifyManifestSignature(manifestSecret, manifest.AuthFields(m), m.ManifestSignature) {
			return errors.New("invalid manifest signature")
		}
		if m.VerificationMode == manifest.VerificationFullList && m.TotalChunks > 0 {
			root, _, rootErr := manifest.MerkleV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, m.Chunks)
			if rootErr != nil || root != m.MerkleRoot {
				return errors.New("v3 manifest Merkle root mismatch")
			}
		}
	}
	dataKey := append([]byte(nil), s.compatibilityDataKey...)
	if m.KeyEnvelope != nil {
		if len(dataKey) != 0 {
			return errors.New("production key envelope cannot be combined with development -data-key-file")
		}
		if s.receiverKeyring == nil || s.receiverID == "" {
			return errors.New("key envelope requires Receiver identity and private keyring")
		}
		envelope := *m.KeyEnvelope
		privateKey, keyErr := s.receiverKeyring.PrivateKey(s.receiverID, envelope.ReceiverKeyID, envelope.CreatedAt)
		if keyErr != nil {
			return keyErr
		}
		binding := keyenvelope.Binding{SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestBindingDigest: manifest.EnvelopeBindingDigest(m), FileID: m.FileID, FileVersion: m.FileVersion, SenderKeyID: envelope.SenderKeyID, ReceiverID: s.receiverID, ReceiverKeyID: envelope.ReceiverKeyID, CreatedAt: envelope.CreatedAt, ExpiresAt: envelope.ExpiresAt}
		dataKey, err = keyenvelope.UnwrapKey(envelope, privateKey, binding, time.Now().UTC())
		if err != nil {
			return err
		}
	} else if s.requireKeyEnvelope && m.Encryption.Enabled {
		return errors.New("strict Receiver requires an authenticated session-key envelope")
	}
	if m.Encryption.Enabled && len(dataKey) != transfercrypto.DataKeySize {
		return errors.New("encrypted manifest requires an envelope or explicit development data key")
	}

	chunks := make(map[int]protocol.Chunk, len(m.Chunks))
	for _, chunk := range m.Chunks {
		if chunk.Index < 0 {
			return fmt.Errorf("manifest contains negative chunk index %d", chunk.Index)
		}
		if _, ok := chunks[chunk.Index]; ok {
			return ErrDuplicateIndex
		}
		chunks[chunk.Index] = chunk
	}

	now := time.Now().UTC()
	s.sessions[m.SessionID] = &sessionState{manifest: m, chunks: chunks, secret: append([]byte(nil), manifestSecret...), dataKey: append([]byte(nil), dataKey...), manifestDigest: manifest.IdentityDigest(m), lifecycle: "created", createdAt: now, updatedAt: now, expiresAt: now.Add(retention), cryptoComplete: m.FormatVersion == 2}
	s.completed[m.SessionID] = make(map[int]protocol.Chunk, len(m.Chunks))
	s.usedNonce[m.SessionID] = make(map[string]struct{}, len(m.Chunks))
	s.erasureShardData[m.SessionID] = make(map[int]map[int][]byte)
	s.reconstructedGroups[m.SessionID] = make(map[int]bool)
	return nil
}

func (s *Store) handleUploadChunk(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	r.Body = http.MaxBytesReader(w, r.Body, s.maxChunkBytes+(1<<20))
	multipartReader, err := r.MultipartReader()
	if err != nil {
		stopRejectedUploadReads(w, r)
		writeJSON(w, http.StatusBadRequest, UploadResponse{
			Status:     protocol.ResultRejected,
			ChunkIndex: 0,
			Reason:     string(protocol.RejectMalformed),
		})
		return
	}
	var req UploadRequest
	var resp UploadResponse
	foundChunk := false
	for {
		part, nextErr := multipartReader.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			err = nextErr
			break
		}
		if part.FormName() == uploadFieldChunk {
			if s.requirePeerIdentity && !peerCertificateMatchesAgent(r, req.AgentID) {
				resp = s.rejectedUnlocked(req, protocol.RejectInvalidHMAC)
				foundChunk = true
				break
			}
			resp = s.VerifyAndWriteStream(req, part)
			foundChunk = true
			// Part.Close drains unread payload. A refusal must return promptly;
			// the handler never needs the next part after the chunk.
			if resp.Status == protocol.ResultAccepted {
				_ = part.Close()
			}
			break
		}
		value, readErr := io.ReadAll(io.LimitReader(part, 64<<10))
		_ = part.Close()
		if readErr != nil {
			err = readErr
			break
		}
		if assignErr := assignUploadField(&req, part.FormName(), string(value)); assignErr != nil {
			err = assignErr
			break
		}
	}
	if err != nil || !foundChunk {
		stopRejectedUploadReads(w, r)
		writeJSON(w, http.StatusBadRequest, UploadResponse{Status: protocol.ResultRejected, Reason: string(protocol.RejectMalformed)})
		return
	}
	status := http.StatusOK
	observability.Add("receiver_uploads_total", 1)
	observability.Add("receiver_verification_nanoseconds_total", time.Since(started).Nanoseconds())
	if resp.Status == protocol.ResultRejected {
		stopRejectedUploadReads(w, r)
		observability.Add("receiver_rejected_total", 1)
		status = http.StatusBadRequest
	} else {
		observability.Add("receiver_accepted_total", 1)
		if req.Size > 0 {
			observability.Add("receiver_accepted_bytes_total", req.Size)
		}
	}
	writeJSON(w, status, resp)
}

// HTTP/1 otherwise drains unread request bytes before replying and again when
// closing the body. Closing this refused connection and expiring only its read
// deadline makes both paths bounded while preserving the signed response.
// HTTP/2 handles independent stream bodies without HTTP/1's drain path.
func stopRejectedUploadReads(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
}

func peerCertificateMatchesAgent(r *http.Request, agentID string) bool {
	if agentID == "" || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	certificate := r.TLS.PeerCertificates[0]
	if certificate.Subject.CommonName == agentID {
		return true
	}
	for _, name := range certificate.DNSNames {
		if name == agentID {
			return true
		}
	}
	return false
}

func assignUploadField(req *UploadRequest, name, value string) error {
	var err error
	switch name {
	case "file_id":
		req.FileID = value
	case "file_version":
		req.FileVersion = value
	case "session_id":
		req.SessionID = value
	case "agent_id":
		req.AgentID = value
	case "assigned_agent":
		req.AssignedAgent = value
	case "assignment_signature":
		req.AssignmentSignature = value
	case "capability_token":
		req.CapabilityToken = value
	case "chunk_index":
		req.ChunkIndex, err = strconv.Atoi(value)
	case "attempt":
		req.Attempt, err = strconv.Atoi(value)
	case "offset":
		req.Offset, err = strconv.ParseInt(value, 10, 64)
	case "size":
		req.Size, err = strconv.ParseInt(value, 10, 64)
	case "blake3_hash":
		req.BLAKE3Hash = value
	case "nonce":
		req.Nonce = value
	case "hmac_signature":
		req.HMACSignature = value
	case "plaintext_size":
		if value != "" {
			req.PlaintextSize, err = strconv.ParseInt(value, 10, 64)
		}
	case "plaintext_blake3":
		req.PlaintextHash = value
	case "payload_blake3":
		req.PayloadHash = value
	case "aead_nonce":
		req.AEADNonce = value
	case "merkle_proof":
		if value != "" {
			var decoded []byte
			decoded, err = base64.RawURLEncoding.DecodeString(value)
			if err == nil {
				err = json.Unmarshal(decoded, &req.MerkleProof)
			}
		}
	case "content_proof", "agent_delivery_claim":
		if value != "" {
			var decoded []byte
			decoded, err = base64.RawURLEncoding.DecodeString(value)
			if err == nil {
				var claim protocol.AgentDeliveryClaim
				err = json.Unmarshal(decoded, &claim)
				if err == nil {
					if name == "content_proof" {
						req.ContentProof = &claim
					} else {
						req.AgentDeliveryClaim = &claim
					}
				}
			}
		}
	case "group_id":
		req.GroupID, err = strconv.Atoi(value)
	case "shard_index":
		req.ShardIndex, err = strconv.Atoi(value)
	case "shard_role":
		req.ShardRole = value
	case "data_shards":
		req.DataShards, err = strconv.Atoi(value)
	case "parity_shards":
		req.ParityShards, err = strconv.Atoi(value)
	case "original_group_size":
		req.OriginalGroupSize, err = strconv.ParseInt(value, 10, 64)
	case "original_shard_size":
		req.OriginalShardSize, err = strconv.ParseInt(value, 10, 64)
	case "group_blake3":
		req.GroupHash = value
	}
	return err
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Store) handleStatus(w http.ResponseWriter, r *http.Request) {
	status, ok := s.SessionStatus(r.URL.Query().Get("session_id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown session"})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func parseUploadRequest(r *http.Request) (UploadRequest, error) {
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		return UploadRequest{}, err
	}

	file, _, err := r.FormFile(uploadFieldChunk)
	if err != nil {
		return UploadRequest{}, err
	}
	defer file.Close()

	data, err := readMultipartFile(file)
	if err != nil {
		return UploadRequest{}, err
	}

	index, err := strconv.Atoi(r.FormValue("chunk_index"))
	if err != nil {
		return UploadRequest{}, err
	}
	attempt, err := strconv.Atoi(r.FormValue("attempt"))
	if err != nil {
		return UploadRequest{}, err
	}
	offset, err := strconv.ParseInt(r.FormValue("offset"), 10, 64)
	if err != nil {
		return UploadRequest{}, err
	}
	size, err := strconv.ParseInt(r.FormValue("size"), 10, 64)
	if err != nil {
		return UploadRequest{}, err
	}

	return UploadRequest{
		FileID:              r.FormValue("file_id"),
		FileVersion:         r.FormValue("file_version"),
		SessionID:           r.FormValue("session_id"),
		ChunkIndex:          index,
		Attempt:             attempt,
		AgentID:             r.FormValue("agent_id"),
		AssignedAgent:       r.FormValue("assigned_agent"),
		AssignmentSignature: r.FormValue("assignment_signature"),
		CapabilityToken:     r.FormValue("capability_token"),
		Offset:              offset,
		Size:                size,
		BLAKE3Hash:          r.FormValue("blake3_hash"),
		Nonce:               r.FormValue("nonce"),
		HMACSignature:       r.FormValue("hmac_signature"),
		PlaintextHash:       r.FormValue("plaintext_blake3"),
		PayloadHash:         r.FormValue("payload_blake3"),
		AEADNonce:           r.FormValue("aead_nonce"),
		Data:                data,
	}, nil
}

func readMultipartFile(file multipart.File) ([]byte, error) {
	return io.ReadAll(file)
}

func (s *Store) validAssignment(req UploadRequest) bool {
	if req.AssignedAgent != "" && req.AgentID != req.AssignedAgent {
		return false
	}
	return transfercrypto.VerifyAssignmentSignature(s.sessionSecret(req.SessionID), transfercrypto.AssignmentAuthFields{
		FileID: req.FileID, FileVersion: req.FileVersion, SessionID: req.SessionID,
		ChunkIndex: req.ChunkIndex, Attempt: req.Attempt, AssignedAgent: req.AssignedAgent,
	}, req.AssignmentSignature)
}

func (s *Store) verifyAgentDeliveryClaim(req UploadRequest, session *sessionState, now time.Time) error {
	claim := req.AgentDeliveryClaim
	if claim == nil {
		if s.requireAgentSignatures {
			return errors.New("unsigned legacy delivery claim rejected in strict mode")
		}
		return nil
	}
	if claim.ProtocolVersion != transfercrypto.AgentSignatureVersion {
		return errors.New("Agent delivery signature downgrade rejected")
	}
	payloadHash := req.PayloadHash
	if payloadHash == "" {
		payloadHash = req.BLAKE3Hash
	}
	if claim.AgentID != req.AgentID || claim.SessionID != req.SessionID || claim.ManifestID != session.manifest.ManifestID || claim.ManifestDigest != session.manifestDigest || claim.ChunkIndex != req.ChunkIndex || claim.Attempt != req.Attempt || claim.PayloadHash != payloadHash ||
		claim.GroupID != req.GroupID || claim.ShardIndex != req.ShardIndex || claim.ShardRole != req.ShardRole || claim.DataShards != req.DataShards || claim.ParityShards != req.ParityShards || claim.OriginalGroupSize != req.OriginalGroupSize || claim.OriginalShardSize != req.OriginalShardSize || claim.GroupHash != req.GroupHash {
		return errors.New("Agent delivery claim context mismatch")
	}
	key, err := s.agentKeyring.PublicKey(claim.AgentID, claim.AgentKeyID, claim.Timestamp)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentDeliveryClaimSignature(key, *claim) {
		return errors.New("invalid Ed25519 Agent delivery signature")
	}
	return s.agentReplay.ValidateTimestampAndNonce(claim.AgentID, claim.AgentKeyID, claim.RequestID, claim.SessionID, claim.Timestamp, now)
}

func (s *Store) verifyCapability(req UploadRequest, session *sessionState, now time.Time) error {
	if req.CapabilityToken == "" {
		if s.requireCapabilities {
			return errors.New("capability required")
		}
		return nil
	}
	if s.capabilityVerifier == nil {
		return errors.New("capability verifier is not configured")
	}
	token, err := capability.Decode(req.CapabilityToken)
	if err != nil {
		return err
	}
	claims := token.Claims
	if claims.AgentID != req.AgentID {
		return errors.New("capability Agent mismatch")
	}
	if req.AgentDeliveryClaim != nil && claims.AgentKeyID != req.AgentDeliveryClaim.AgentKeyID {
		return errors.New("capability Agent key mismatch")
	}
	profile := session.manifest.StorageProfile
	if profile == "" {
		profile = manifest.StorageProfileReplicated
	}
	expected := capability.Context{AgentID: req.AgentID, AgentKeyID: claims.AgentKeyID, SessionID: req.SessionID, ManifestDigest: session.manifestDigest, StorageProfile: profile, GroupID: req.GroupID, ChunkIndex: req.ChunkIndex, ShardIndex: req.ShardIndex, ShardRole: req.ShardRole, AssignmentID: fmt.Sprintf("task:%s:%s:%d:%d", req.FileID, req.SessionID, req.ChunkIndex, req.Attempt), Attempt: req.Attempt}
	_, err = s.capabilityVerifier.Validate(req.CapabilityToken, expected, capability.OperationDeliver, now, true)
	return err
}

func (s *Store) rejected(req UploadRequest, reason protocol.RejectionReason) UploadResponse {
	return UploadResponse{
		Status:            protocol.ResultRejected,
		ChunkIndex:        req.ChunkIndex,
		Reason:            string(reason),
		Receipt:           s.receipt(req, protocol.ResultRejected, string(reason)),
		FinalFileHash:     s.finalHash[req.SessionID],
		FinalFileVerified: s.finalVerified[req.SessionID],
		FinalFileError:    s.finalError[req.SessionID],
	}
}

func (s *Store) accepted(req UploadRequest) UploadResponse {
	return s.acceptedLocked(req, false)
}

// Only a new replicated v3 write calls this helper, after its staging Sync
// succeeded and before releasing Store.mu. No intervening payload write is
// possible; any final verification truncates and synchronizes independently.
// Duplicate deliveries and recovery always use accepted's fresh Sync gate.
func (s *Store) acceptedWithSyncedPayloadLocked(req UploadRequest) UploadResponse {
	return s.acceptedLocked(req, true)
}

func (s *Store) acceptedLocked(req UploadRequest, payloadSynced bool) UploadResponse {
	if session := s.sessions[req.SessionID]; session != nil && session.manifest.StorageProfile == manifest.StorageProfileErasureCoded && !s.finalVerified[req.SessionID] && s.finalError[req.SessionID] != "" {
		if _, err := s.retryErasureGroupsLocked(req.SessionID, session.manifest); err != nil {
			s.finalError[req.SessionID] = err.Error()
			_ = s.persistLedgerLocked()
			return s.rejected(req, erasureReconstructionRejection(err))
		}
	}
	if session := s.sessions[req.SessionID]; session != nil && s.asyncFinalize {
		s.startFinalizeLocked(req.SessionID, session)
	} else if session != nil && !s.finalVerified[req.SessionID] && s.readyForFinalFileLocked(req.SessionID, session.manifest) {
		if err := s.verifyFinalFileLocked(req.SessionID, session.manifest); err != nil {
			return s.rejected(req, finalFileRejection(err))
		}
	}
	// This is the single successful-upload durability gate: persist synchronizes
	// staging bytes before atomically committing the ledger, then receipt signing
	// may advertise them. Keep it on retries too: a failed earlier ledger commit
	// does not prove durability even when the payload is already published. The
	// verified in-memory evidence remains available for a retry/status recovery.
	var err error
	if payloadSynced {
		err = s.writeLedgerLocked()
	} else {
		err = s.persistLedgerLocked()
	}
	if err != nil {
		s.finalVerified[req.SessionID] = false
		s.finalError[req.SessionID] = err.Error()
		return s.rejected(req, protocol.RejectWriteFailed)
	}
	return UploadResponse{
		Status:            protocol.ResultAccepted,
		ChunkIndex:        req.ChunkIndex,
		Reason:            "",
		Receipt:           s.receipt(req, protocol.ResultAccepted, ""),
		FinalFileHash:     s.finalHash[req.SessionID],
		FinalFileVerified: s.finalVerified[req.SessionID],
		FinalFileError:    s.finalError[req.SessionID],
	}
}

func writeJSON(w http.ResponseWriter, status int, resp any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func sameChunkMetadata(chunk protocol.Chunk, req UploadRequest) bool {
	return chunk.Index == req.ChunkIndex &&
		chunk.Offset == req.Offset &&
		chunk.Size == req.Size &&
		chunk.BLAKE3Hash == req.BLAKE3Hash &&
		chunk.Nonce == req.Nonce &&
		chunk.HMACSignature == req.HMACSignature &&
		(chunk.PlaintextSize == 0 || chunk.PlaintextSize == req.PlaintextSize) &&
		(chunk.PlaintextHash == "" || chunk.PlaintextHash == req.PlaintextHash) &&
		(chunk.PayloadHash == "" || chunk.PayloadHash == req.PayloadHash) &&
		chunk.AEADNonce == req.AEADNonce
}

func (s *Store) receipt(req UploadRequest, status protocol.ChunkResultStatus, reason string) *protocol.Receipt {
	receipt := &protocol.Receipt{
		ProtocolVersion:   1,
		FileID:            req.FileID,
		FileVersion:       req.FileVersion,
		SessionID:         req.SessionID,
		ChunkIndex:        req.ChunkIndex,
		Attempt:           req.Attempt,
		AgentID:           req.AgentID,
		Status:            string(status),
		Reason:            reason,
		Nonce:             req.Nonce,
		BLAKE3Hash:        req.BLAKE3Hash,
		FinalFileHash:     s.finalHash[req.SessionID],
		FinalFileVerified: s.finalVerified[req.SessionID],
	}
	if session := s.sessions[req.SessionID]; session != nil && session.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
		receipt.ProtocolVersion = 2
		if s.reconstructedGroups[req.SessionID][req.GroupID] {
			receipt.ReconstructedGroup = req.GroupID
			for _, chunk := range session.manifest.Chunks {
				if chunk.GroupID == req.GroupID {
					receipt.SatisfiedChunks = append(receipt.SatisfiedChunks, chunk.Index)
				}
			}
		}
	}
	if req.ContentProof != nil {
		receipt.ProtocolVersion = 3
		receipt.ContentProof = req.ContentProof
		receipt.ObservedPayloadHash = req.observedPayloadHash
		receipt.SourceAuthenticated = req.contentSourceAuthenticated
	}
	if s.requireProvenanceV2 {
		receipt.ProtocolVersion = 4
		receipt.DestinationID = s.receiverID
		receipt.ReceiverKeyID = s.evidenceKeyID
	}
	receipt.Signature = transfercrypto.SignReceipt(s.sessionSecret(req.SessionID), transfercrypto.ReceiptAuthFields{
		DestinationID: receipt.DestinationID, ReceiverKeyID: receipt.ReceiverKeyID,
		ContentProof: receipt.ContentProof, ObservedPayloadHash: receipt.ObservedPayloadHash, SourceAuthenticated: receipt.SourceAuthenticated,
		Version:            receipt.ProtocolVersion,
		FileID:             receipt.FileID,
		FileVersion:        receipt.FileVersion,
		SessionID:          receipt.SessionID,
		Index:              receipt.ChunkIndex,
		Attempt:            receipt.Attempt,
		AgentID:            receipt.AgentID,
		Status:             receipt.Status,
		Reason:             receipt.Reason,
		Nonce:              receipt.Nonce,
		Hash:               receipt.BLAKE3Hash,
		FinalFileHash:      receipt.FinalFileHash,
		FinalFileVerified:  receipt.FinalFileVerified,
		ReconstructedGroup: receipt.ReconstructedGroup,
		SatisfiedChunks:    receipt.SatisfiedChunks,
	})
	if s.requireProvenanceV2 {
		receipt.ReceiverSignature = transfercrypto.SignReceiverReceipt(s.evidenceSigningKey, *receipt)
	}
	return receipt
}

func (s *Store) sessionSecret(sessionID string) []byte {
	if session, ok := s.sessions[sessionID]; ok && len(session.secret) > 0 {
		return session.secret
	}
	return s.secret
}

func (s *Store) manifestSecret(keyID string) ([]byte, error) {
	if s.keyring == nil {
		return s.secret, nil
	}
	key, ok := s.keyring[keyID]
	if !ok {
		return nil, fmt.Errorf("unknown or revoked manifest key ID %q", keyID)
	}
	return key, nil
}
