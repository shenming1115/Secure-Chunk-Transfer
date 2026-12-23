package transfercrypto

import (
	"strings"
	"testing"
)

func TestBLAKE3ChunkHashVerification(t *testing.T) {
	data := []byte("verified chunk payload")
	hash := BLAKE3Hex(data)

	if !VerifyBLAKE3Hex(data, hash) {
		t.Fatal("expected valid BLAKE3 hash to verify")
	}
	if VerifyBLAKE3Hex([]byte("tampered chunk payload"), hash) {
		t.Fatal("expected tampered data to fail BLAKE3 verification")
	}
	if VerifyBLAKE3Hex(data, strings.Repeat("0", BLAKE3HexSize-1)) {
		t.Fatal("expected malformed hash length to fail verification")
	}
}
