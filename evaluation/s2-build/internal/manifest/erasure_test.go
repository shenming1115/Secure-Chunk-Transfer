package manifest

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
)

func TestGenerateErasureRejectsUnboundedShardSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, []byte("bounded"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := transfercrypto.GenerateDataKey()
	if err != nil {
		t.Fatal(err)
	}
	_, err = GenerateErasureV4(context.Background(), path, erasure.MaxShardPlaintextBytes+1, "session", "1", "key", []byte("secret"), key, VerificationFullList, erasure.Profile{DataShards: 2, ParityShards: 1})
	if err == nil {
		t.Fatal("unbounded erasure shard size accepted")
	}
}

func TestLoadRejectsEmptyErasureManifestWithoutPanic(t *testing.T) {
	m := Manifest{FormatVersion: FormatVersion4, DigestAlgorithm: "BLAKE3-256", KeyID: "key", FileID: "file", FileVersion: "1", SessionID: "session", ManifestID: "manifest", ManifestSignature: "signature", VerificationMode: VerificationFullList, StorageProfile: StorageProfileErasureCoded, ChunkSize: 1, ErasureCoding: ErasureCodingMetadata{Version: 1, DataShards: 2, ParityShards: 1, GroupDataBytes: 2}}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("empty v4 erasure manifest accepted")
	}
}

func TestErasureMerkleAndChunkSignatureBindShardIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(path, []byte("authenticated erasure shard identity"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := []byte("secret")
	key, err := transfercrypto.GenerateDataKey()
	if err != nil {
		t.Fatal(err)
	}
	m, err := GenerateErasureV4(context.Background(), path, 8, "session", "1", "key", secret, key, VerificationFullList, erasure.Profile{DataShards: 3, ParityShards: 1})
	if err != nil {
		t.Fatal(err)
	}
	root, proofs, err := MerkleV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, m.Chunks)
	if err != nil || root != m.MerkleRoot {
		t.Fatalf("valid erasure Merkle tree failed: %v", err)
	}
	original := m.Chunks[0]
	if !VerifyMerkleProofV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, root, original, proofs[0]) || !transfercrypto.VerifyChunkSignature(secret, ChunkAuthFields(m, original), original.HMACSignature) {
		t.Fatal("valid authenticated erasure shard rejected")
	}
	altered := original
	altered.GroupID++
	if VerifyMerkleProofV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, root, altered, proofs[0]) {
		t.Fatal("Merkle proof accepted altered erasure group")
	}
	if transfercrypto.VerifyChunkSignature(secret, ChunkAuthFields(m, altered), original.HMACSignature) {
		t.Fatal("chunk signature accepted altered erasure group")
	}
}
