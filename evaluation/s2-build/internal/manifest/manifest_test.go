package manifest

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestGenerateFromFileBuildsAuthenticatedManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.bin")
	data := []byte("abcdefghijklmnopqrstuvwxyz")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	m, err := GenerateFromFile(context.Background(), path, 10, "session-1", []byte("dev-secret"))
	if err != nil {
		t.Fatal(err)
	}

	if m.SessionID != "session-1" {
		t.Fatalf("session id = %q, want session-1", m.SessionID)
	}
	if m.TotalFileSize != int64(len(data)) {
		t.Fatalf("total file size = %d, want %d", m.TotalFileSize, len(data))
	}
	if m.TotalChunks != 3 || len(m.Chunks) != 3 {
		t.Fatalf("chunks = %d/%d, want 3", m.TotalChunks, len(m.Chunks))
	}
	if m.FinalFileHash != transfercrypto.BLAKE3Hex(data) {
		t.Fatal("final file hash does not match source bytes")
	}

	seenNonces := make(map[string]struct{}, len(m.Chunks))
	for _, chunk := range m.Chunks {
		if chunk.Nonce == "" {
			t.Fatalf("chunk %d nonce is empty", chunk.Index)
		}
		if _, ok := seenNonces[chunk.Nonce]; ok {
			t.Fatalf("chunk %d reused nonce %q", chunk.Index, chunk.Nonce)
		}
		seenNonces[chunk.Nonce] = struct{}{}

		fields := transfercrypto.ChunkAuthFields{
			FileID:      m.FileID,
			FileVersion: m.FileVersion,
			SessionID:   m.SessionID,
			Index:       chunk.Index,
			Offset:      chunk.Offset,
			Size:        chunk.Size,
			Hash:        chunk.BLAKE3Hash,
			Nonce:       chunk.Nonce,
		}
		if !transfercrypto.VerifyChunkSignature([]byte("dev-secret"), fields, chunk.HMACSignature) {
			t.Fatalf("chunk %d signature did not verify", chunk.Index)
		}
		start := int(chunk.Offset)
		end := start + int(chunk.Size)
		if !transfercrypto.VerifyBLAKE3Hex(data[start:end], chunk.BLAKE3Hash) {
			t.Fatalf("chunk %d hash did not verify", chunk.Index)
		}
	}
}

func TestLoadRejectsMalformedOrDowngradedManifestTopology(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(source, []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	base, err := GenerateFromFileWithOptions(context.Background(), source, 4, "session", "v1", "key", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*Manifest){
		"unsupported_version":     func(m *Manifest) { m.FormatVersion = 1 },
		"algorithm_downgrade":     func(m *Manifest) { m.DigestAlgorithm = "SHA-1" },
		"duplicate_nonce":         func(m *Manifest) { m.Chunks[1].Nonce = m.Chunks[0].Nonce },
		"gap":                     func(m *Manifest) { m.Chunks[1].Offset++ },
		"file_size_mismatch":      func(m *Manifest) { m.TotalFileSize++ },
		"integer_overflow":        func(m *Manifest) { m.Chunks[0].Offset = math.MaxInt64; m.Chunks[0].Size = 2 },
		"invalid_merkle_encoding": func(m *Manifest) { m.MerkleRoot = "not-hex" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			copyValue := *base
			copyValue.Chunks = append([]protocol.Chunk(nil), base.Chunks...)
			mutate(&copyValue)
			path := filepath.Join(dir, name+".json")
			if err := Save(path, &copyValue); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadWithLimits(path, 100, 1<<20); err == nil {
				t.Fatal("malformed manifest was accepted")
			}
		})
	}
}

func TestGeneratedManifestHasVerifiedMerkleRootAndSignature(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "merkle.bin")
	if err := os.WriteFile(path, []byte("merkle authenticated manifest"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := GenerateFromFileWithOptions(context.Background(), path, 5, "session", "v3", "key-2026-08", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	root, err := MerkleRoot(m.Chunks)
	if err != nil {
		t.Fatal(err)
	}
	if m.FormatVersion != 2 || m.KeyID != "key-2026-08" || root != m.MerkleRoot {
		t.Fatalf("unexpected manifest metadata: %+v", m)
	}
	if !transfercrypto.VerifyManifestSignature([]byte("secret"), AuthFields(m), m.ManifestSignature) {
		t.Fatal("manifest signature did not verify")
	}
	m.MerkleRoot = "tampered"
	if transfercrypto.VerifyManifestSignature([]byte("secret"), AuthFields(m), m.ManifestSignature) {
		t.Fatal("tampered manifest signature verified")
	}
}

func TestSaveReplacesManifestWithPrivateCrashSafeWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manifest.json")
	first := &Manifest{FormatVersion: 2, KeyID: "first"}
	if err := Save(path, first); err != nil {
		t.Fatal(err)
	}
	second := &Manifest{FormatVersion: 2, KeyID: "second"}
	if err := Save(path, second); err != nil {
		t.Fatal(err)
	}
	loaded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(loaded, []byte(`"key_id": "second"`)) {
		t.Fatalf("replacement manifest not written: %s", loaded)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("manifest is not private: info=%v err=%v", info, err)
		}
	}
}
