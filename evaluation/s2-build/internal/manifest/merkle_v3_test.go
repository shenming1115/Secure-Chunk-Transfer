package manifest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestGenerateLoadV3EncryptedRootOnlyDoesNotExposeHashList(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(source, []byte("abcdefghijk"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := transfercrypto.GenerateDataKey()
	secret := []byte("manifest-secret")
	m, err := GenerateV3(context.Background(), source, 4, "session-v3", "1", "key", secret, GenerateOptions{VerificationMode: VerificationMerkleRoot, DataKey: key})
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range m.Chunks {
		if chunk.BLAKE3Hash != "" || chunk.PayloadHash != "" || chunk.PlaintextHash != "" {
			t.Fatal("root-only manifest disclosed per-chunk hash list")
		}
	}
	if err := Save(manifestPath, m); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.FormatVersion != 3 || !loaded.Encryption.Enabled || !transfercrypto.VerifyManifestSignature(secret, AuthFields(loaded), loaded.ManifestSignature) {
		t.Fatal("v3 authenticated round trip failed")
	}
	loaded.Chunks[1].AEADNonce = loaded.Chunks[0].AEADNonce
	if err := Save(manifestPath, loaded); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(manifestPath); err == nil {
		t.Fatal("duplicate AEAD nonce accepted")
	}
}

func TestGenerateV3EmptyFilePolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.bin")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateV3(context.Background(), path, 4, "s", "1", "key", []byte("secret"), GenerateOptions{VerificationMode: VerificationMerkleRoot}); err == nil {
		t.Fatal("root-only empty file accepted")
	}
	m, err := GenerateV3(context.Background(), path, 4, "s", "1", "key", []byte("secret"), GenerateOptions{VerificationMode: VerificationFullList})
	if err != nil {
		t.Fatal(err)
	}
	if m.TotalChunks != 0 || m.MerkleRoot == "" {
		t.Fatal("full-list empty-file representation invalid")
	}
}

func merkleChunks(n int) []protocol.Chunk {
	chunks := make([]protocol.Chunk, n)
	for i := range chunks {
		chunks[i] = protocol.Chunk{Index: i, Offset: int64(i * 4), Size: 4, PlaintextSize: 4, PlaintextHash: transfercrypto.BLAKE3Hex([]byte(fmt.Sprintf("p-%d", i))), PayloadHash: transfercrypto.BLAKE3Hex([]byte(fmt.Sprintf("c-%d", i))), AEADNonce: fmt.Sprintf("n-%d", i)}
	}
	return chunks
}

func TestMerkleV3EmptyPolicyAndOneOddTrees(t *testing.T) {
	if _, _, err := MerkleV3("m", "s", "f", "1", nil); err == nil {
		t.Fatal("empty Merkle tree must be rejected")
	}
	for _, count := range []int{1, 3, 5} {
		chunks := merkleChunks(count)
		root, proofs, err := MerkleV3("m", "s", "f", "1", chunks)
		if err != nil {
			t.Fatal(err)
		}
		for i := range chunks {
			if !VerifyMerkleProofV3("m", "s", "f", "1", root, chunks[i], proofs[i]) {
				t.Fatalf("count=%d index=%d proof rejected", count, i)
			}
		}
	}
}

func TestMerkleV3RejectsProofMutationOrderReuseIndexAndRoot(t *testing.T) {
	chunks := merkleChunks(4)
	root, proofs, _ := MerkleV3("m", "s", "f", "1", chunks)
	mutated := append([]protocol.MerkleProofNode(nil), proofs[1]...)
	mutated[0].Hash = "00"
	if VerifyMerkleProofV3("m", "s", "f", "1", root, chunks[1], mutated) {
		t.Fatal("malformed proof accepted")
	}
	reversed := append([]protocol.MerkleProofNode(nil), proofs[1]...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	if VerifyMerkleProofV3("m", "s", "f", "1", root, chunks[1], reversed) {
		t.Fatal("reordered proof accepted")
	}
	if VerifyMerkleProofV3("m", "s", "f", "1", root, chunks[2], proofs[1]) {
		t.Fatal("cross-chunk proof reuse accepted")
	}
	wrongIndex := chunks[1]
	wrongIndex.Index++
	if VerifyMerkleProofV3("m", "s", "f", "1", root, wrongIndex, proofs[1]) {
		t.Fatal("wrong index accepted")
	}
	if VerifyMerkleProofV3("m", "s", "f", "1", transfercrypto.BLAKE3Hex([]byte("wrong")), chunks[1], proofs[1]) {
		t.Fatal("wrong root accepted")
	}
}
