package transfercrypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/capstone/secure-transfer/internal/protocol"
)

// A multi-receiver result's lane identity is covered by the Agent signature,
// so a relay cannot re-route a signed result to another receiver lane.
func TestAgentResultSignatureCoversReceiverID(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result := protocol.ChunkResult{AgentID: "a1", SessionID: "s", ChunkIndex: 3, Attempt: 1, Status: protocol.ResultCompleted, ReceiverID: "r1"}
	result.AgentSignature = SignAgentResult(private, result)
	if !VerifyAgentResultSignature(public, result) {
		t.Fatal("valid lane result rejected")
	}
	rerouted := result
	rerouted.ReceiverID = "r2"
	if VerifyAgentResultSignature(public, rerouted) {
		t.Fatal("receiver_id change kept a valid Agent signature")
	}
	stripped := result
	stripped.ReceiverID = ""
	if VerifyAgentResultSignature(public, stripped) {
		t.Fatal("removing receiver_id kept a valid Agent signature")
	}
}
