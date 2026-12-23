package transfercrypto

import "testing"

func TestReceiptVerificationSucceedsForValidReceipt(t *testing.T) {
	secret := []byte("dev-secret")
	fields := ReceiptAuthFields{
		FileID:    "file-1",
		SessionID: "session-1",
		Index:     1,
		Attempt:   2,
		AgentID:   "agent-a",
		Status:    "accepted",
		Reason:    "",
		Nonce:     "nonce",
		Hash:      BLAKE3Hex([]byte("chunk")),
	}
	signature := SignReceipt(secret, fields)

	if !VerifyReceiptSignature(secret, fields, signature) {
		t.Fatal("expected valid receipt signature to verify")
	}
}

func TestReceiptVerificationFailsWhenBoundFieldsChange(t *testing.T) {
	secret := []byte("dev-secret")
	fields := ReceiptAuthFields{
		FileID:    "file-1",
		SessionID: "session-1",
		Index:     1,
		Attempt:   2,
		AgentID:   "agent-a",
		Status:    "accepted",
		Reason:    "",
		Nonce:     "nonce",
		Hash:      BLAKE3Hex([]byte("chunk")),
	}
	signature := SignReceipt(secret, fields)

	tests := map[string]func(ReceiptAuthFields) ReceiptAuthFields{
		"attempt": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.Attempt++
			return f
		},
		"agent_id": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.AgentID = "agent-b"
			return f
		},
		"file_version": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.FileVersion = "v2"
			return f
		},
		"final_file_hash": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.FinalFileHash = "different"
			return f
		},
		"final_file_verified": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.FinalFileVerified = true
			return f
		},
		"status": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.Status = "rejected"
			return f
		},
		"reason": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.Reason = "hash_mismatch"
			return f
		},
		"chunk_index": func(f ReceiptAuthFields) ReceiptAuthFields {
			f.Index = 2
			return f
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			if VerifyReceiptSignature(secret, mutate(fields), signature) {
				t.Fatalf("expected changed %s to invalidate receipt", name)
			}
		})
	}
}
