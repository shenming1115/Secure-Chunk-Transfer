package transfercrypto

import (
	"testing"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestStatusSignatureBindsFinalVerificationState(t *testing.T) {
	secret := []byte("secret")
	fields := StatusAuthFields{SessionID: "session", CompletedChunks: 4, TotalChunks: 4, ExpectedFinalHash: "expected", ActualFinalHash: "expected", FinalVerified: true}
	signature := SignStatus(secret, fields)
	if !VerifyStatusSignature(secret, fields, signature) {
		t.Fatal("valid status signature rejected")
	}
	fields.FinalVerified = false
	if VerifyStatusSignature(secret, fields, signature) {
		t.Fatal("modified final verification state accepted")
	}
}

func TestStatusV4SignatureBindsErasureRecovery(t *testing.T) {
	secret := []byte("secret")
	fields := StatusAuthFields{Version: 4, SessionID: "session", ErasureGroups: []protocol.ErasureGroupStatus{{GroupID: 4, VerifiedShards: 4, RequiredShards: 4, TotalShards: 6, Reconstructed: true}}}
	signature := SignStatus(secret, fields)
	if !VerifyStatusSignature(secret, fields, signature) {
		t.Fatal("valid v4 erasure status rejected")
	}
	fields.ErasureGroups[0].VerifiedShards = 3
	if VerifyStatusSignature(secret, fields, signature) {
		t.Fatal("tampered erasure recovery status accepted")
	}
}

func TestStatusV5SignatureBindsCryptoTiming(t *testing.T) {
	secret := []byte("secret")
	fields := StatusAuthFields{Version: 5, SessionID: "session", ChunkHashNS: 42, ChunkAuthNS: 17, FinalHashNS: 91, CryptoTimingComplete: true}
	signature := SignStatus(secret, fields)
	if !VerifyStatusSignature(secret, fields, signature) {
		t.Fatal("valid timing signature rejected")
	}
	fields.ChunkHashNS++
	if VerifyStatusSignature(secret, fields, signature) {
		t.Fatal("modified crypto timing accepted")
	}
}
