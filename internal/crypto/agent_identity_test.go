package transfercrypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"github.com/capstone/secure-transfer/internal/protocol"
	"testing"
	"time"
)

func TestEd25519HeartbeatResultAndDeliveryClaims(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	heartbeat := protocol.AgentHeartbeat{ProtocolVersion: 2, AgentID: "a", AgentKeyID: "k", Timestamp: time.Now().UTC(), RequestID: "request", Capacity: 2}
	heartbeat.AgentSignature = SignAgentHeartbeat(private, heartbeat)
	if !VerifyAgentHeartbeatSignature(public, heartbeat) {
		t.Fatal("valid heartbeat rejected")
	}
	tampered := heartbeat
	tampered.Capacity++
	if VerifyAgentHeartbeatSignature(public, tampered) {
		t.Fatal("tampered capacity accepted")
	}
	result := protocol.ChunkResult{ProtocolVersion: 2, AgentID: "a", AgentKeyID: "k", SessionID: "s", ManifestID: "m", ManifestDigest: "d", ChunkIndex: 2, RequestID: "r", CompletedAt: time.Now().UTC()}
	result.AgentSignature = SignAgentResult(private, result)
	if !VerifyAgentResultSignature(public, result) {
		t.Fatal("valid result rejected")
	}
	result.SessionID = "other"
	if VerifyAgentResultSignature(public, result) {
		t.Fatal("cross-session result replay accepted")
	}
	claim := protocol.AgentDeliveryClaim{ProtocolVersion: 1, AgentID: "a", AgentKeyID: "k", SessionID: "s", ManifestID: "m", ManifestDigest: "d", ChunkIndex: 2, Attempt: 1, PayloadHash: "h", GroupID: 3, ShardIndex: 1, ShardRole: "data", DataShards: 4, ParityShards: 2, OriginalGroupSize: 31, OriginalShardSize: 8, GroupHash: "g", Timestamp: time.Now().UTC(), RequestID: "c"}
	claim.Signature = SignAgentDeliveryClaim(private, claim)
	if !VerifyAgentDeliveryClaimSignature(public, claim) {
		t.Fatal("valid delivery claim rejected")
	}
	claim.AgentID = "b"
	if VerifyAgentDeliveryClaimSignature(public, claim) {
		t.Fatal("cross-Agent delivery replay accepted")
	}
	claim.AgentID = "a"
	claim.GroupID++
	if VerifyAgentDeliveryClaimSignature(public, claim) {
		t.Fatal("altered signed erasure group accepted")
	}
}
