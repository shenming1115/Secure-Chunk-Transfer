package sender

import (
	"encoding/base64"
	"errors"
	"io"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func configureErasureSecureServer(s *Server, m *manifest.Manifest, dataKey []byte) (*Server, error) {
	if len(dataKey) != transfercrypto.DataKeySize {
		s.Close()
		return nil, errors.New("erasure sender requires data key")
	}
	profile := erasure.Profile{DataShards: m.ErasureCoding.DataShards, ParityShards: m.ErasureCoding.ParityShards}
	chunks := make([]protocol.Chunk, len(m.Chunks))
	groupStart := 0
	for groupStart < len(m.Chunks) {
		descriptor := m.Chunks[groupStart]
		groupCount := profile.DataShards + profile.ParityShards
		if groupStart+groupCount > len(m.Chunks) {
			s.Close()
			return nil, errors.New("incomplete erasure group in manifest")
		}
		group := make([]byte, descriptor.OriginalGroupSize)
		if _, err := s.file.ReadAt(group, descriptor.Offset); err != nil && err != io.EOF {
			s.Close()
			return nil, err
		}
		shards, _, err := erasure.Encode(group, profile)
		if err != nil {
			s.Close()
			return nil, err
		}
		for localIndex, shard := range shards {
			chunk := m.Chunks[groupStart+localIndex]
			chunk.PlaintextHash = transfercrypto.BLAKE3Hex(shard)
			nonce, err := base64.RawURLEncoding.DecodeString(chunk.AEADNonce)
			if err != nil {
				s.Close()
				return nil, err
			}
			payload, err := transfercrypto.EncryptChunk(dataKey, nonce, shard, erasureAAD(m, chunk))
			if err != nil {
				s.Close()
				return nil, err
			}
			chunk.PayloadHash = transfercrypto.BLAKE3Hex(payload)
			chunk.BLAKE3Hash = chunk.PayloadHash
			chunk.Size = int64(len(payload))
			chunks[groupStart+localIndex] = chunk
		}
		groupStart += groupCount
	}
	root, proofs, err := manifest.MerkleV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, chunks)
	if err != nil || root != m.MerkleRoot {
		s.Close()
		return nil, errors.New("erasure source/manifest Merkle mismatch")
	}
	for i := range chunks {
		chunks[i].MerkleProof = proofs[i]
	}
	s.manifest = m
	s.dataKey = append([]byte(nil), dataKey...)
	s.secureChunks = chunks
	return s, nil
}

func erasureAAD(m *manifest.Manifest, chunk protocol.Chunk) transfercrypto.ChunkAADFields {
	return transfercrypto.ChunkAADFields{ManifestID: m.ManifestID, SessionID: m.SessionID, FileID: m.FileID, FileVersion: m.FileVersion, ChunkIndex: chunk.Index, Offset: chunk.Offset, PlaintextSize: chunk.PlaintextSize, StorageProfile: m.StorageProfile, GroupID: chunk.GroupID, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, DataShards: chunk.DataShards, ParityShards: chunk.ParityShards, OriginalGroupSize: chunk.OriginalGroupSize, OriginalShardSize: chunk.OriginalShardSize, GroupHash: chunk.GroupHash}
}

func (s *Server) securePayload(chunk protocol.Chunk) ([]byte, error) {
	if s.manifest.StorageProfile == manifest.StorageProfileErasureCoded {
		profile := erasure.Profile{DataShards: chunk.DataShards, ParityShards: chunk.ParityShards}
		group := make([]byte, chunk.OriginalGroupSize)
		if _, err := s.file.ReadAt(group, chunk.Offset); err != nil && err != io.EOF {
			return nil, err
		}
		shards, _, err := erasure.Encode(group, profile)
		if err != nil {
			return nil, err
		}
		nonce, err := base64.RawURLEncoding.DecodeString(chunk.AEADNonce)
		if err != nil {
			return nil, err
		}
		return transfercrypto.EncryptChunk(s.dataKey, nonce, shards[chunk.ShardIndex], erasureAAD(s.manifest, chunk))
	}
	plain := make([]byte, chunk.PlaintextSize)
	if _, err := s.file.ReadAt(plain, chunk.Offset); err != nil && err != io.EOF {
		return nil, err
	}
	if !s.manifest.Encryption.Enabled {
		return plain, nil
	}
	nonce, err := base64.RawURLEncoding.DecodeString(chunk.AEADNonce)
	if err != nil {
		return nil, err
	}
	return transfercrypto.EncryptChunk(s.dataKey, nonce, plain, transfercrypto.ChunkAADFields{ManifestID: s.manifest.ManifestID, SessionID: s.manifest.SessionID, FileID: s.manifest.FileID, FileVersion: s.manifest.FileVersion, ChunkIndex: chunk.Index, Offset: chunk.Offset, PlaintextSize: chunk.PlaintextSize})
}
