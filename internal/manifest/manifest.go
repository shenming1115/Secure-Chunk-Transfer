package manifest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

const DefaultSessionIDBytes = 16

type Manifest struct {
	FormatVersion     int                   `json:"format_version"`
	KeyID             string                `json:"key_id"`
	DigestAlgorithm   string                `json:"digest_algorithm"`
	FileID            string                `json:"file_id"`
	FileVersion       string                `json:"file_version"`
	SessionID         string                `json:"session_id"`
	TotalFileSize     int64                 `json:"total_file_size"`
	ChunkSize         int64                 `json:"chunk_size"`
	TotalChunks       int                   `json:"total_chunks"`
	FinalFileHash     string                `json:"final_file_hash"`
	MerkleRoot        string                `json:"merkle_root"`
	ManifestSignature string                `json:"manifest_signature"`
	ManifestID        string                `json:"manifest_id,omitempty"`
	VerificationMode  string                `json:"verification_mode,omitempty"`
	Encryption        EncryptionMetadata    `json:"encryption,omitempty"`
	StorageProfile    string                `json:"storage_profile,omitempty"`
	ErasureCoding     ErasureCodingMetadata `json:"erasure_coding,omitempty"`
	KeyEnvelope       *keyenvelope.Envelope `json:"key_envelope,omitempty"`
	Chunks            []protocol.Chunk      `json:"chunks"`

	// Multi-receiver sessions (two or more destinations) list every intended
	// Receiver and carry one session-key envelope per Receiver, in the same
	// order. Both are absent for single-receiver manifests, which keep using
	// KeyEnvelope exactly as before.
	Recipients   []string               `json:"recipients,omitempty"`
	KeyEnvelopes []keyenvelope.Envelope `json:"key_envelopes,omitempty"`
}

const (
	FormatVersion3         = 3
	FormatVersion4         = 4
	VerificationFullList   = "full-list"
	VerificationMerkleRoot = "merkle-root"
)

const (
	StorageProfileReplicated   = "replicated"
	StorageProfileErasureCoded = "erasure-coded"
)

type ErasureCodingMetadata struct {
	Version        int   `json:"version,omitempty"`
	DataShards     int   `json:"data_shards,omitempty"`
	ParityShards   int   `json:"parity_shards,omitempty"`
	GroupDataBytes int64 `json:"group_data_bytes,omitempty"`
}

type EncryptionMetadata struct {
	Enabled       bool   `json:"enabled"`
	Version       int    `json:"version,omitempty"`
	Algorithm     string `json:"algorithm,omitempty"`
	NonceEncoding string `json:"nonce_encoding,omitempty"`
	AADVersion    int    `json:"aad_version,omitempty"`
}

type GenerateOptions struct {
	VerificationMode string
	DataKey          []byte
}

func GenerateFromFile(ctx context.Context, path string, chunkSize int64, sessionID string, secret []byte) (*Manifest, error) {
	return GenerateFromFileWithVersion(ctx, path, chunkSize, sessionID, "1", secret)
}

func GenerateFromFileWithVersion(ctx context.Context, path string, chunkSize int64, sessionID, fileVersion string, secret []byte) (*Manifest, error) {
	return GenerateFromFileWithOptions(ctx, path, chunkSize, sessionID, fileVersion, "hmac-default", secret)
}

func GenerateFromFileWithOptions(ctx context.Context, path string, chunkSize int64, sessionID, fileVersion, keyID string, secret []byte) (*Manifest, error) {
	if chunkSize <= 0 {
		return nil, errors.New("chunk size must be positive")
	}
	if len(secret) == 0 {
		return nil, errors.New("secret must not be empty")
	}
	if fileVersion == "" {
		return nil, errors.New("file version must not be empty")
	}
	if sessionID == "" {
		var err error
		sessionID, err = NewSessionID()
		if err != nil {
			return nil, err
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}

	finalHash, err := hashWholeFile(ctx, path)
	if err != nil {
		return nil, err
	}

	totalSize := info.Size()
	totalChunks := int((totalSize + chunkSize - 1) / chunkSize)
	fileID := "file-" + finalHash[:16]
	chunks := make([]protocol.Chunk, 0, totalChunks)

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, chunkSize)
	for idx := 0; idx < totalChunks; idx++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		offset := int64(idx) * chunkSize
		remaining := totalSize - offset
		readSize := chunkSize
		if remaining < readSize {
			readSize = remaining
		}

		n, err := io.ReadFull(f, buf[:readSize])
		if err != nil && err != io.ErrUnexpectedEOF {
			return nil, err
		}
		if int64(n) != readSize {
			return nil, fmt.Errorf("chunk %d: expected %d bytes, read %d", idx, readSize, n)
		}

		nonce, err := randomHex(16)
		if err != nil {
			return nil, err
		}

		chunkHash := transfercrypto.BLAKE3Hex(buf[:n])
		fields := transfercrypto.ChunkAuthFields{
			FileID:      fileID,
			FileVersion: fileVersion,
			SessionID:   sessionID,
			Index:       idx,
			Offset:      offset,
			Size:        int64(n),
			Hash:        chunkHash,
			Nonce:       nonce,
		}

		chunks = append(chunks, protocol.Chunk{
			Index:         idx,
			Offset:        offset,
			Size:          int64(n),
			BLAKE3Hash:    chunkHash,
			Nonce:         nonce,
			HMACSignature: transfercrypto.SignChunk(secret, fields),
		})
	}

	merkleRoot, err := MerkleRoot(chunks)
	if err != nil {
		return nil, err
	}
	m := &Manifest{
		FormatVersion:   2,
		KeyID:           keyID,
		DigestAlgorithm: "BLAKE3-256",
		FileID:          fileID,
		FileVersion:     fileVersion,
		SessionID:       sessionID,
		TotalFileSize:   totalSize,
		ChunkSize:       chunkSize,
		TotalChunks:     totalChunks,
		FinalFileHash:   finalHash,
		MerkleRoot:      merkleRoot,
		Chunks:          chunks,
	}
	m.ManifestSignature = transfercrypto.SignManifest(secret, AuthFields(m))
	return m, nil
}

// GenerateV3 creates a versioned manifest with optional XChaCha20-Poly1305
// payload encryption and either a full hash list or a Merkle-root commitment.
func GenerateV3(ctx context.Context, path string, chunkSize int64, sessionID, fileVersion, keyID string, secret []byte, options GenerateOptions) (*Manifest, error) {
	if chunkSize <= 0 || len(secret) == 0 || fileVersion == "" {
		return nil, errors.New("chunk size, secret, and file version are required")
	}
	if options.VerificationMode == "" {
		options.VerificationMode = VerificationFullList
	}
	if options.VerificationMode != VerificationFullList && options.VerificationMode != VerificationMerkleRoot {
		return nil, fmt.Errorf("unsupported verification mode %q", options.VerificationMode)
	}
	if sessionID == "" {
		var err error
		sessionID, err = NewSessionID()
		if err != nil {
			return nil, err
		}
	}
	manifestID, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s is a directory", path)
	}
	finalHash, err := hashWholeFile(ctx, path)
	if err != nil {
		return nil, err
	}
	totalSize := info.Size()
	totalChunks := int((totalSize + chunkSize - 1) / chunkSize)
	if options.VerificationMode == VerificationMerkleRoot && totalChunks == 0 {
		return nil, errors.New("merkle-root mode rejects empty files; use full-list mode")
	}
	fileID := "file-" + finalHash[:16]
	m := &Manifest{FormatVersion: FormatVersion3, KeyID: keyID, DigestAlgorithm: "BLAKE3-256", ManifestID: manifestID,
		VerificationMode: options.VerificationMode, FileID: fileID, FileVersion: fileVersion, SessionID: sessionID,
		TotalFileSize: totalSize, ChunkSize: chunkSize, TotalChunks: totalChunks, FinalFileHash: finalHash}
	if len(options.DataKey) > 0 {
		if len(options.DataKey) != transfercrypto.DataKeySize {
			return nil, errors.New("invalid data key length")
		}
		m.Encryption = EncryptionMetadata{Enabled: true, Version: 1, Algorithm: transfercrypto.EncryptionAlgorithmXChaCha20Poly1305, NonceEncoding: "base64url-no-padding", AADVersion: transfercrypto.EncryptionAADVersion}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, chunkSize)
	leafChunks := make([]protocol.Chunk, 0, totalChunks)
	for idx := 0; idx < totalChunks; idx++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		offset := int64(idx) * chunkSize
		plainSize := min(chunkSize, totalSize-offset)
		n, readErr := io.ReadFull(f, buf[:plainSize])
		if readErr != nil && readErr != io.ErrUnexpectedEOF {
			return nil, readErr
		}
		plain := append([]byte(nil), buf[:n]...)
		replayNonce, err := randomHex(16)
		if err != nil {
			return nil, err
		}
		chunk := protocol.Chunk{Index: idx, Offset: offset, PlaintextSize: int64(n), PlaintextHash: transfercrypto.BLAKE3Hex(plain), Nonce: replayNonce}
		payload := plain
		if m.Encryption.Enabled {
			nonce, err := transfercrypto.GenerateXNonce()
			if err != nil {
				return nil, err
			}
			chunk.AEADNonce = base64.RawURLEncoding.EncodeToString(nonce)
			payload, err = transfercrypto.EncryptChunk(options.DataKey, nonce, plain, transfercrypto.ChunkAADFields{ManifestID: manifestID, SessionID: sessionID, FileID: fileID, FileVersion: fileVersion, ChunkIndex: idx, Offset: offset, PlaintextSize: int64(n)})
			if err != nil {
				return nil, err
			}
		}
		chunk.Size = int64(len(payload))
		chunk.PayloadHash = transfercrypto.BLAKE3Hex(payload)
		chunk.BLAKE3Hash = chunk.PayloadHash
		leafChunks = append(leafChunks, chunk)
	}
	if totalChunks == 0 {
		m.MerkleRoot = transfercrypto.BLAKE3Hex([]byte("secure-transfer-merkle-empty-v1"))
	} else {
		m.MerkleRoot, _, err = MerkleV3(manifestID, sessionID, fileID, fileVersion, leafChunks)
		if err != nil {
			return nil, err
		}
	}
	for i := range leafChunks {
		chunk := leafChunks[i]
		if options.VerificationMode == VerificationMerkleRoot {
			chunk.PlaintextHash = ""
			chunk.PayloadHash = ""
			chunk.BLAKE3Hash = ""
		}
		chunk.HMACSignature = transfercrypto.SignChunk(secret, ChunkAuthFields(m, chunk))
		m.Chunks = append(m.Chunks, chunk)
	}
	m.ManifestSignature = transfercrypto.SignManifest(secret, AuthFields(m))
	return m, nil
}

func AuthFields(m *Manifest) transfercrypto.ManifestAuthFields {
	envelopeDigest := ""
	if m.KeyEnvelope != nil {
		envelopeDigest = keyenvelope.Digest(*m.KeyEnvelope)
	}
	return transfercrypto.ManifestAuthFields{FormatVersion: m.FormatVersion, KeyID: m.KeyID, FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, TotalFileSize: m.TotalFileSize, ChunkSize: m.ChunkSize, TotalChunks: m.TotalChunks, FinalFileHash: m.FinalFileHash, MerkleRoot: m.MerkleRoot, ManifestID: m.ManifestID, VerificationMode: m.VerificationMode, EncryptionEnabled: m.Encryption.Enabled, EncryptionVersion: m.Encryption.Version, EncryptionAlgorithm: m.Encryption.Algorithm, NonceEncoding: m.Encryption.NonceEncoding, AADVersion: m.Encryption.AADVersion, StorageProfile: m.StorageProfile, CodingVersion: m.ErasureCoding.Version, DataShards: m.ErasureCoding.DataShards, ParityShards: m.ErasureCoding.ParityShards, GroupDataBytes: m.ErasureCoding.GroupDataBytes, EnvelopeDigest: envelopeDigest, RecipientsDigest: RecipientsDigest(m)}
}

// EnvelopeBindingDigest is the canonical manifest digest used inside the key
// envelope. The envelope and manifest signature are intentionally excluded to
// avoid a circular digest; the outer manifest HMAC authenticates both.
func EnvelopeBindingDigest(m *Manifest) string {
	if m == nil {
		return ""
	}
	copyValue := *m
	copyValue.KeyEnvelope = nil
	copyValue.KeyEnvelopes = nil
	copyValue.Recipients = nil
	copyValue.ManifestSignature = ""
	b, _ := json.Marshal(copyValue)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func AttachKeyEnvelope(m *Manifest, manifestSecret, dataKey, receiverPublicKey []byte, receiverID, receiverKeyID, senderKeyID string, createdAt, expiresAt time.Time) error {
	if m == nil || m.FormatVersion < FormatVersion3 || !m.Encryption.Enabled {
		return errors.New("key envelope requires an encrypted v3/v4 manifest")
	}
	if m.KeyEnvelope != nil {
		return errors.New("manifest already contains a key envelope")
	}
	binding := keyenvelope.Binding{SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestBindingDigest: EnvelopeBindingDigest(m), FileID: m.FileID, FileVersion: m.FileVersion, SenderKeyID: senderKeyID, ReceiverID: receiverID, ReceiverKeyID: receiverKeyID, CreatedAt: createdAt.UTC(), ExpiresAt: expiresAt.UTC()}
	envelope, err := keyenvelope.WrapKey(dataKey, receiverPublicKey, binding)
	if err != nil {
		return err
	}
	m.KeyEnvelope = &envelope
	m.ManifestSignature = transfercrypto.SignManifest(manifestSecret, AuthFields(m))
	return nil
}

func ChunkAuthFields(m *Manifest, chunk protocol.Chunk) transfercrypto.ChunkAuthFields {
	return transfercrypto.ChunkAuthFields{AuthVersion: m.FormatVersion, ManifestID: m.ManifestID, VerificationMode: m.VerificationMode,
		FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, Index: chunk.Index, Offset: chunk.Offset,
		Size: chunk.Size, Hash: chunk.BLAKE3Hash, Nonce: chunk.Nonce, PlaintextSize: chunk.PlaintextSize,
		PlaintextHash: chunk.PlaintextHash, PayloadHash: chunk.PayloadHash, AEADNonce: chunk.AEADNonce,
		StorageProfile: m.StorageProfile, GroupID: chunk.GroupID, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, DataShards: chunk.DataShards, ParityShards: chunk.ParityShards, OriginalGroupSize: chunk.OriginalGroupSize, OriginalShardSize: chunk.OriginalShardSize, GroupHash: chunk.GroupHash}
}

func MerkleRoot(chunks []protocol.Chunk) (string, error) {
	if len(chunks) == 0 {
		return transfercrypto.BLAKE3Hex(nil), nil
	}
	level := make([][]byte, len(chunks))
	for i, chunk := range chunks {
		decoded, err := hex.DecodeString(chunk.BLAKE3Hash)
		if err != nil {
			return "", fmt.Errorf("chunk %d hash: %w", chunk.Index, err)
		}
		level[i] = decoded
	}
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			right := level[i]
			if i+1 < len(level) {
				right = level[i+1]
			}
			combined := append(append([]byte(nil), level[i]...), right...)
			digest, _ := hex.DecodeString(transfercrypto.BLAKE3Hex(combined))
			next = append(next, digest)
		}
		level = next
	}
	return hex.EncodeToString(level[0]), nil
}

func Load(path string) (*Manifest, error) {
	return LoadWithLimits(path, 10_000_000, 1<<30)
}

func LoadWithLimits(path string, maxChunks int, maxManifestBytes int64) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if maxChunks <= 0 || maxManifestBytes <= 0 {
		return nil, errors.New("manifest limits must be positive")
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxManifestBytes {
		return nil, fmt.Errorf("manifest size %d exceeds limit %d", info.Size(), maxManifestBytes)
	}
	var m Manifest
	decoder := json.NewDecoder(io.LimitReader(f, maxManifestBytes+1))
	if err := decoder.Decode(&m); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("manifest must contain exactly one JSON value")
	}
	if m.FormatVersion != 2 && m.FormatVersion != FormatVersion3 && m.FormatVersion != FormatVersion4 {
		return nil, fmt.Errorf("unsupported manifest format version %d", m.FormatVersion)
	}
	if m.DigestAlgorithm != "BLAKE3-256" {
		return nil, fmt.Errorf("unsupported digest algorithm %q", m.DigestAlgorithm)
	}
	if m.KeyID == "" || m.FileID == "" || m.FileVersion == "" || m.SessionID == "" || m.ManifestSignature == "" {
		return nil, errors.New("manifest identity, key ID, and signature fields are required")
	}
	if err := validateRecipients(&m); err != nil {
		return nil, err
	}
	if m.FormatVersion >= FormatVersion3 {
		if m.ManifestID == "" {
			return nil, errors.New("v3 manifest_id is required")
		}
		if m.VerificationMode != VerificationFullList && m.VerificationMode != VerificationMerkleRoot {
			return nil, errors.New("invalid v3 verification_mode")
		}
		if m.Encryption.Enabled && (m.Encryption.Version != 1 || m.Encryption.Algorithm != transfercrypto.EncryptionAlgorithmXChaCha20Poly1305 || m.Encryption.NonceEncoding != "base64url-no-padding" || m.Encryption.AADVersion != transfercrypto.EncryptionAADVersion) {
			return nil, errors.New("unsupported v3 encryption metadata")
		}
		if m.KeyEnvelope != nil {
			if !m.Encryption.Enabled {
				return nil, errors.New("unencrypted manifest must not contain a key envelope")
			}
			if m.KeyEnvelope.Version != keyenvelope.EnvelopeVersion || m.KeyEnvelope.KDF != keyenvelope.KDFAlgorithm || m.KeyEnvelope.Wrap != keyenvelope.WrapAlgorithm {
				return nil, errors.New("unsupported session-key envelope")
			}
			if m.KeyEnvelope.SessionID != m.SessionID || m.KeyEnvelope.ManifestID != m.ManifestID || m.KeyEnvelope.FileID != m.FileID || m.KeyEnvelope.FileVersion != m.FileVersion || m.KeyEnvelope.ManifestBindingDigest != EnvelopeBindingDigest(&m) {
				return nil, errors.New("session-key envelope manifest binding mismatch")
			}
		}
		if m.VerificationMode == VerificationMerkleRoot && m.TotalChunks == 0 {
			return nil, errors.New("merkle-root mode rejects empty files")
		}
		if m.FormatVersion == FormatVersion4 {
			if m.StorageProfile != StorageProfileErasureCoded || m.ErasureCoding.Version != 1 {
				return nil, errors.New("invalid v4 erasure storage profile")
			}
			if err := (erasure.Profile{DataShards: m.ErasureCoding.DataShards, ParityShards: m.ErasureCoding.ParityShards}).Validate(); err != nil {
				return nil, err
			}
			if m.TotalFileSize <= 0 || m.TotalChunks == 0 {
				return nil, errors.New("v4 erasure-coded mode rejects empty files")
			}
			if m.ChunkSize > erasure.MaxShardPlaintextBytes || m.ChunkSize > erasure.MaxGroupDataBytes/int64(m.ErasureCoding.DataShards) || m.ErasureCoding.GroupDataBytes != m.ChunkSize*int64(m.ErasureCoding.DataShards) {
				return nil, errors.New("v4 erasure shard/group bounds are invalid")
			}
		} else if m.StorageProfile != "" && m.StorageProfile != StorageProfileReplicated {
			return nil, errors.New("v3 storage profile must be replicated or omitted")
		}
	}
	if m.TotalFileSize < 0 || m.ChunkSize <= 0 {
		return nil, errors.New("manifest file and chunk sizes are invalid")
	}
	if err := validateDigest("final_file_hash", m.FinalFileHash); err != nil {
		return nil, err
	}
	if err := validateDigest("merkle_root", m.MerkleRoot); err != nil {
		return nil, err
	}
	if m.TotalChunks < 0 || m.TotalChunks > maxChunks || len(m.Chunks) != m.TotalChunks {
		return nil, errors.New("manifest chunk count is invalid or above limit")
	}
	seenNonces := make(map[string]struct{}, len(m.Chunks))
	seenAEADNonces := make(map[string]struct{}, len(m.Chunks))
	for index, chunk := range m.Chunks {
		plainSize := chunk.Size
		if m.FormatVersion >= 3 {
			if m.FormatVersion == FormatVersion4 {
				if err := ValidateErasureChunk(&m, chunk); err != nil {
					return nil, err
				}
			}
			plainSize = chunk.PlaintextSize
		}
		maxPayload := m.ChunkSize
		if m.Encryption.Enabled {
			maxPayload += 16
		}
		if chunk.Index != index || chunk.Offset < 0 || chunk.Size <= 0 || chunk.Size > maxPayload || plainSize <= 0 || plainSize > m.ChunkSize || chunk.Offset > math.MaxInt64-plainSize {
			return nil, fmt.Errorf("invalid chunk topology at index %d", index)
		}
		if index == 0 && chunk.Offset != 0 {
			return nil, errors.New("first chunk must start at offset zero")
		}
		if index > 0 && m.FormatVersion < FormatVersion4 {
			previous := m.Chunks[index-1]
			previousSize := previous.Size
			if m.FormatVersion >= 3 {
				previousSize = previous.PlaintextSize
			}
			if chunk.Offset != previous.Offset+previousSize {
				return nil, fmt.Errorf("non-contiguous chunk topology at index %d", index)
			}
		}
		if chunk.Nonce == "" || chunk.HMACSignature == "" {
			return nil, fmt.Errorf("chunk %d authentication fields are empty", index)
		}
		if _, exists := seenNonces[chunk.Nonce]; exists {
			return nil, fmt.Errorf("duplicate nonce at chunk %d", index)
		}
		seenNonces[chunk.Nonce] = struct{}{}
		if m.FormatVersion == 2 || m.VerificationMode == VerificationFullList {
			if err := validateDigest(fmt.Sprintf("chunk %d blake3_hash", index), chunk.BLAKE3Hash); err != nil {
				return nil, err
			}
		}
		if m.FormatVersion >= 3 {
			if m.VerificationMode == VerificationFullList {
				if err := validateDigest(fmt.Sprintf("chunk %d plaintext_blake3", index), chunk.PlaintextHash); err != nil {
					return nil, err
				}
				if err := validateDigest(fmt.Sprintf("chunk %d payload_blake3", index), chunk.PayloadHash); err != nil {
					return nil, err
				}
			} else if chunk.BLAKE3Hash != "" || chunk.PlaintextHash != "" || chunk.PayloadHash != "" {
				return nil, fmt.Errorf("merkle-root chunk %d must not disclose hash list", index)
			}
			if m.Encryption.Enabled {
				nonce, err := base64.RawURLEncoding.DecodeString(chunk.AEADNonce)
				if err != nil || len(nonce) != transfercrypto.XNonceSize {
					return nil, fmt.Errorf("chunk %d has invalid AEAD nonce", index)
				}
				if _, exists := seenAEADNonces[chunk.AEADNonce]; exists {
					return nil, fmt.Errorf("duplicate AEAD nonce at chunk %d", index)
				}
				seenAEADNonces[chunk.AEADNonce] = struct{}{}
			} else if chunk.AEADNonce != "" {
				return nil, fmt.Errorf("unencrypted chunk %d has AEAD nonce", index)
			}
		}
	}
	if len(m.Chunks) == 0 && m.TotalFileSize != 0 {
		return nil, errors.New("non-empty file has no chunks")
	}
	if len(m.Chunks) > 0 && m.FormatVersion < FormatVersion4 {
		last := m.Chunks[len(m.Chunks)-1]
		lastSize := last.Size
		if m.FormatVersion >= 3 {
			lastSize = last.PlaintextSize
		}
		if last.Offset+lastSize != m.TotalFileSize {
			return nil, errors.New("chunk topology does not match total_file_size")
		}
	}
	if m.FormatVersion == FormatVersion4 {
		groupWidth := m.ErasureCoding.DataShards + m.ErasureCoding.ParityShards
		if groupWidth <= 0 || len(m.Chunks)%groupWidth != 0 {
			return nil, errors.New("v4 manifest contains incomplete erasure group")
		}
		for start := 0; start < len(m.Chunks); start += groupWidth {
			first := m.Chunks[start]
			for local := 0; local < groupWidth; local++ {
				chunk := m.Chunks[start+local]
				if chunk.GroupID != first.GroupID || chunk.ShardIndex != local || chunk.Offset != first.Offset || chunk.OriginalGroupSize != first.OriginalGroupSize || chunk.GroupHash != first.GroupHash {
					return nil, fmt.Errorf("inconsistent erasure group at chunk %d", start+local)
				}
			}
			if first.Offset+first.OriginalGroupSize > m.TotalFileSize {
				return nil, errors.New("erasure group exceeds final file size")
			}
			if start > 0 {
				previous := m.Chunks[start-groupWidth]
				if first.Offset != previous.Offset+previous.OriginalGroupSize {
					return nil, errors.New("non-contiguous erasure group topology")
				}
			}
		}
		last := m.Chunks[len(m.Chunks)-groupWidth]
		if last.Offset+last.OriginalGroupSize != m.TotalFileSize {
			return nil, errors.New("erasure groups do not cover final file")
		}
	}
	return &m, nil
}

func validateDigest(name, value string) error {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("%s must be a 32-byte hexadecimal digest", name)
	}
	return nil
}

func Save(path string, m *Manifest) error {
	if m == nil {
		return errors.New("manifest must not be nil")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".manifest-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_ = tmp.Chmod(0o600)

	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return storageutil.AtomicReplace(tmpPath, path)
}

func IdentityDigest(m *Manifest) string {
	if m == nil {
		return ""
	}
	b, _ := json.Marshal(m)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func NewSessionID() (string, error) {
	return randomHex(DefaultSessionIDBytes)
}

func hashWholeFile(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	return transfercrypto.BLAKE3ReaderHex(&contextReader{ctx: ctx, r: f})
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
