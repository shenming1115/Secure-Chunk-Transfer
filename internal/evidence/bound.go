package evidence

import (
	"encoding/hex"
	"errors"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"reflect"
	"time"
)

const BuildRevision = "cp2-provenance2-live-r2-20260924"

// VerifyBoundContent authenticates the representation actually assessed (v2 bytes,
// v3 ciphertext, v4 encrypted shard), not the plaintext reconstructed later.
// The witness supplies root-only metadata, authenticated against the manifest.
func VerifyBoundContent(ring *identity.Keyring, p *protocol.AgentDeliveryClaim, m *manifest.Manifest, agent string, index, attempt int, observed, destination string, now time.Time) (string, error) {
	fail := func() (string, error) { return "", errors.New("unknown_bound_content") }
	if ring == nil || p == nil || m == nil || p.ProtocolVersion != 3 || p.ExpectedChunk == nil || index < 0 || index >= len(m.Chunks) || attempt < 1 || destination == "" || p.DestinationID != destination {
		return fail()
	}
	if p.AgentID != agent || p.SessionID != m.SessionID || p.ManifestID != m.ManifestID || p.ManifestDigest != manifest.IdentityDigest(m) || p.ChunkIndex != index || p.Attempt != attempt || p.PayloadHash != observed || len(observed) != 64 || p.RequestID == "" || len(p.RequestID) > 128 {
		return fail()
	}
	if p.Timestamp.Before(now.Add(-2*time.Minute)) || p.Timestamp.After(now.Add(30*time.Second)) {
		return fail()
	}
	if decoded, err := hex.DecodeString(observed); err != nil || len(decoded) != 32 {
		return fail()
	}
	key, err := ring.PublicKey(agent, p.AgentKeyID, now)
	if err != nil || !transfercrypto.VerifyAgentDeliveryClaimSignature(key, *p) {
		return fail()
	}
	c := *p.ExpectedChunk
	expected := m.Chunks[index]
	if c.Index != expected.Index || c.Offset != expected.Offset || c.Size != expected.Size || c.Nonce != expected.Nonce || c.AEADNonce != expected.AEADNonce || c.HMACSignature != expected.HMACSignature || c.GroupID != expected.GroupID || c.ShardIndex != expected.ShardIndex || c.ShardRole != expected.ShardRole || c.DataShards != expected.DataShards || c.ParityShards != expected.ParityShards || c.OriginalGroupSize != expected.OriginalGroupSize || c.OriginalShardSize != expected.OriginalShardSize {
		return fail()
	}
	if p.GroupID != c.GroupID || p.ShardIndex != c.ShardIndex || p.ShardRole != c.ShardRole || p.DataShards != c.DataShards || p.ParityShards != c.ParityShards || p.OriginalGroupSize != c.OriginalGroupSize || p.OriginalShardSize != c.OriginalShardSize || p.GroupHash != c.GroupHash {
		return fail()
	}
	if m.FormatVersion >= 3 && m.VerificationMode == manifest.VerificationMerkleRoot {
		if len(c.MerkleProof) > 64 || !manifest.VerifyMerkleProofV3(m.ManifestID, m.SessionID, m.FileID, m.FileVersion, m.MerkleRoot, c, c.MerkleProof) || c.BLAKE3Hash != c.PayloadHash {
			return fail()
		}
	} else {
		c.MerkleProof = nil
		expected.MerkleProof = nil
		if !reflect.DeepEqual(c, expected) {
			return fail()
		}
	}
	hash := c.PayloadHash
	if hash == "" {
		hash = c.BLAKE3Hash
	}
	if len(hash) != 64 {
		return fail()
	}
	return hash, nil
}
