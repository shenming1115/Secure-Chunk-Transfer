package manifest

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func GenerateErasureV4(ctx context.Context, path string, chunkSize int64, sessionID, fileVersion, keyID string, secret, dataKey []byte, verificationMode string, profile erasure.Profile) (*Manifest, error) {
	if len(dataKey) != transfercrypto.DataKeySize {
		return nil, errors.New("erasure-coded profile requires XChaCha20-Poly1305 data key")
	}
	if err := profile.Validate(); err != nil {
		return nil, err
	}
	if chunkSize <= 0 || verificationMode != VerificationFullList && verificationMode != VerificationMerkleRoot {
		return nil, errors.New("invalid erasure manifest options")
	}
	if chunkSize > erasure.MaxShardPlaintextBytes || chunkSize > erasure.MaxGroupDataBytes/int64(profile.DataShards) {
		return nil, fmt.Errorf("erasure shard/group size exceeds bounded limits")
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
	if info.Size() == 0 {
		return nil, errors.New("erasure-coded mode rejects empty files")
	}
	finalHash, err := hashWholeFile(ctx, path)
	if err != nil {
		return nil, err
	}
	fileID := "file-" + finalHash[:16]
	groupDataBytes := chunkSize * int64(profile.DataShards)
	m := &Manifest{FormatVersion: FormatVersion4, KeyID: keyID, DigestAlgorithm: "BLAKE3-256", ManifestID: manifestID, VerificationMode: verificationMode, StorageProfile: StorageProfileErasureCoded,
		ErasureCoding: ErasureCodingMetadata{Version: 1, DataShards: profile.DataShards, ParityShards: profile.ParityShards, GroupDataBytes: groupDataBytes},
		Encryption:    EncryptionMetadata{Enabled: true, Version: 1, Algorithm: transfercrypto.EncryptionAlgorithmXChaCha20Poly1305, NonceEncoding: "base64url-no-padding", AADVersion: transfercrypto.EncryptionAADVersion},
		FileID:        fileID, FileVersion: fileVersion, SessionID: sessionID, TotalFileSize: info.Size(), ChunkSize: chunkSize, FinalFileHash: finalHash}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	groupBuffer := make([]byte, m.ErasureCoding.GroupDataBytes)
	for groupID, fileOffset := 0, int64(0); fileOffset < info.Size(); groupID, fileOffset = groupID+1, fileOffset+m.ErasureCoding.GroupDataBytes {
		groupSize := min(int64(len(groupBuffer)), info.Size()-fileOffset)
		n, readErr := io.ReadFull(f, groupBuffer[:groupSize])
		if readErr != nil && readErr != io.ErrUnexpectedEOF {
			return nil, readErr
		}
		group := append([]byte(nil), groupBuffer[:n]...)
		groupHash := transfercrypto.BLAKE3Hex(group)
		shards, shardSize, err := erasure.Encode(group, profile)
		if err != nil {
			return nil, err
		}
		for shardIndex, shard := range shards {
			role := "data"
			if shardIndex >= profile.DataShards {
				role = "parity"
			}
			nonce, err := transfercrypto.GenerateXNonce()
			if err != nil {
				return nil, err
			}
			replayNonce, err := randomHex(16)
			if err != nil {
				return nil, err
			}
			index := len(m.Chunks)
			chunk := protocol.Chunk{Index: index, Offset: fileOffset, PlaintextSize: int64(len(shard)), PlaintextHash: transfercrypto.BLAKE3Hex(shard), Nonce: replayNonce, AEADNonce: base64.RawURLEncoding.EncodeToString(nonce), GroupID: groupID, ShardIndex: shardIndex, ShardRole: role, DataShards: profile.DataShards, ParityShards: profile.ParityShards, OriginalGroupSize: int64(len(group)), OriginalShardSize: int64(shardSize), GroupHash: groupHash}
			payload, err := transfercrypto.EncryptChunk(dataKey, nonce, shard, erasureAAD(m, chunk))
			if err != nil {
				return nil, err
			}
			chunk.Size = int64(len(payload))
			chunk.PayloadHash = transfercrypto.BLAKE3Hex(payload)
			chunk.BLAKE3Hash = chunk.PayloadHash
			m.Chunks = append(m.Chunks, chunk)
		}
	}
	m.TotalChunks = len(m.Chunks)
	m.MerkleRoot, _, err = MerkleV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, m.Chunks)
	if err != nil {
		return nil, err
	}
	for i := range m.Chunks {
		if verificationMode == VerificationMerkleRoot {
			m.Chunks[i].BLAKE3Hash = ""
			m.Chunks[i].PayloadHash = ""
			m.Chunks[i].PlaintextHash = ""
		}
		m.Chunks[i].HMACSignature = transfercrypto.SignChunk(secret, ChunkAuthFields(m, m.Chunks[i]))
	}
	m.ManifestSignature = transfercrypto.SignManifest(secret, AuthFields(m))
	return m, nil
}

func erasureAAD(m *Manifest, chunk protocol.Chunk) transfercrypto.ChunkAADFields {
	return transfercrypto.ChunkAADFields{ManifestID: m.ManifestID, SessionID: m.SessionID, FileID: m.FileID, FileVersion: m.FileVersion, ChunkIndex: chunk.Index, Offset: chunk.Offset, PlaintextSize: chunk.PlaintextSize, StorageProfile: m.StorageProfile, GroupID: chunk.GroupID, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, DataShards: chunk.DataShards, ParityShards: chunk.ParityShards, OriginalGroupSize: chunk.OriginalGroupSize, OriginalShardSize: chunk.OriginalShardSize, GroupHash: chunk.GroupHash}
}

func ValidateErasureChunk(m *Manifest, chunk protocol.Chunk) error {
	if m.StorageProfile != StorageProfileErasureCoded || m.FormatVersion != FormatVersion4 {
		return errors.New("not a v4 erasure-coded manifest")
	}
	if chunk.GroupID < 0 || chunk.ShardIndex < 0 || chunk.ShardIndex >= chunk.DataShards+chunk.ParityShards || chunk.DataShards != m.ErasureCoding.DataShards || chunk.ParityShards != m.ErasureCoding.ParityShards || chunk.OriginalGroupSize <= 0 || chunk.OriginalGroupSize > erasure.MaxGroupDataBytes || chunk.OriginalShardSize <= 0 || chunk.OriginalShardSize > erasure.MaxShardPlaintextBytes {
		return fmt.Errorf("invalid erasure metadata for chunk %d", chunk.Index)
	}
	if chunk.ShardRole != "data" && chunk.ShardRole != "parity" || chunk.ShardRole == "data" != (chunk.ShardIndex < chunk.DataShards) {
		return fmt.Errorf("invalid shard role for chunk %d", chunk.Index)
	}
	return validateDigest("group hash", chunk.GroupHash)
}
