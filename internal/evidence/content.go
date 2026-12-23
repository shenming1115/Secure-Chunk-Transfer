package evidence

import (
	"encoding/hex"
	"errors"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"time"

	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

// Version 2 delivery claims commit to the ACTUAL uploaded bytes. Historical
// version 1 claims commit only to requested metadata and cannot prove this.
func VerifyContentProof(ring *identity.Keyring, proof *protocol.AgentDeliveryClaim, m *manifest.Manifest, agentID string, index, attempt int, observed string, now time.Time) error {
	if ring == nil || proof == nil || m == nil || proof.ProtocolVersion != 2 || index < 0 || index >= len(m.Chunks) || attempt < 1 {
		return errors.New("content_provenance_missing")
	}
	if proof.AgentID != agentID || proof.SessionID != m.SessionID || proof.ManifestID != m.ManifestID || proof.ManifestDigest != manifest.IdentityDigest(m) || proof.ChunkIndex != index || proof.Attempt != attempt || proof.PayloadHash != observed || len(observed) != 64 || proof.RequestID == "" {
		return errors.New("content_provenance_binding_invalid")
	}
	if proof.Timestamp.Before(now.Add(-2*time.Minute)) || proof.Timestamp.After(now.Add(30*time.Second)) {
		return errors.New("content_provenance_expired")
	}
	key, err := ring.PublicKey(agentID, proof.AgentKeyID, now)
	if _, err := hex.DecodeString(observed); err != nil {
		return errors.New("content_provenance_hash_invalid")
	}
	if err != nil || !transfercrypto.VerifyAgentDeliveryClaimSignature(key, *proof) {
		return errors.New("content_provenance_signature_invalid")
	}
	return nil
}
