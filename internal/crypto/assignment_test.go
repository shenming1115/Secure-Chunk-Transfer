package transfercrypto

import "testing"

func TestAssignmentSignatureBindsAttemptAndAgent(t *testing.T) {
	secret := []byte("secret")
	fields := AssignmentAuthFields{FileID: "f", FileVersion: "v2", SessionID: "s", ChunkIndex: 3, Attempt: 2, AssignedAgent: "agent-a"}
	signature := SignAssignment(secret, fields)
	if !VerifyAssignmentSignature(secret, fields, signature) {
		t.Fatal("valid assignment rejected")
	}
	fields.AssignedAgent = "agent-b"
	if VerifyAssignmentSignature(secret, fields, signature) {
		t.Fatal("assignment accepted for a different agent")
	}
}
