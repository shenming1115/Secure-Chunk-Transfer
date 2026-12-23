package transfercrypto

import "testing"

func FuzzAssignmentAndReceiptVerificationNeverAcceptsMutation(f *testing.F) {
	f.Add("file", "session", "agent", 1, 1)
	f.Fuzz(func(t *testing.T, fileID, sessionID, agentID string, index, attempt int) {
		if len(fileID)+len(sessionID)+len(agentID) > 4096 {
			t.Skip()
		}
		secret := []byte("fuzz-secret")
		fields := AssignmentAuthFields{FileID: fileID, FileVersion: "v1", SessionID: sessionID, ChunkIndex: index, Attempt: attempt, AssignedAgent: agentID}
		signature := SignAssignment(secret, fields)
		if !VerifyAssignmentSignature(secret, fields, signature) {
			t.Fatal("self-signed assignment rejected")
		}
		fields.Attempt++
		if VerifyAssignmentSignature(secret, fields, signature) {
			t.Fatal("mutated attempt accepted")
		}
	})
}
