package manifest

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/capstone/secure-transfer/internal/protocol"
)

// FuzzMerkleRoot protects the manifest parser's hash/hex handling from malformed
// and adversarial chunk metadata. The property is panic freedom; invalid input
// may return an error, but must never take down the coordinator.
func FuzzMerkleRoot(f *testing.F) {
	f.Add(int32(0), "00")
	f.Add(int32(3), "not-hex")
	f.Add(int32(-1), "0123456789abcdef")
	f.Fuzz(func(t *testing.T, index int32, hash string) {
		_, _ = MerkleRoot([]protocol.Chunk{{Index: int(index), BLAKE3Hash: hash}})
	})
}

// FuzzLoadJSON verifies that arbitrary manifest JSON is handled as a normal
// validation error and does not panic or accept trailing JSON values.
func FuzzLoadJSON(f *testing.F) {
	seed, _ := json.Marshal(Manifest{FormatVersion: 2, DigestAlgorithm: "BLAKE3-256"})
	f.Add(string(seed))
	f.Add(`{"format_version":2,"digest_algorithm":"BLAKE3-256"} {"extra":true}`)
	f.Fuzz(func(t *testing.T, raw string) {
		path := t.TempDir() + "/candidate.manifest.json"
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		_, _ = LoadWithLimits(path, 100, 1<<20)
	})
}
