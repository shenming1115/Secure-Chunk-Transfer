package transfercrypto

import "testing"

func TestHMACSigningAndVerification(t *testing.T) {
	secret := []byte("dev-secret")
	fields := ChunkAuthFields{
		FileID:    "file-abc",
		SessionID: "session-1",
		Index:     7,
		Offset:    1024,
		Size:      512,
		Hash:      BLAKE3Hex([]byte("payload")),
		Nonce:     "nonce-1",
	}

	signature := SignChunk(secret, fields)
	if !VerifyChunkSignature(secret, fields, signature) {
		t.Fatal("expected signature to verify")
	}
}

func TestHMACSigningIsDeterministic(t *testing.T) {
	secret := []byte("dev-secret")
	fields := ChunkAuthFields{
		FileID:    "file-abc",
		SessionID: "session-1",
		Index:     7,
		Offset:    1024,
		Size:      512,
		Hash:      BLAKE3Hex([]byte("payload")),
		Nonce:     "nonce-1",
	}

	first := SignChunk(secret, fields)
	second := SignChunk(secret, fields)
	if first != second {
		t.Fatal("expected signing the same canonical fields to produce the same HMAC")
	}
}

func TestHMACBindsAllSecurityCriticalFields(t *testing.T) {
	secret := []byte("dev-secret")
	fields := ChunkAuthFields{
		FileID:    "file-abc",
		SessionID: "session-1",
		Index:     7,
		Offset:    1024,
		Size:      512,
		Hash:      BLAKE3Hex([]byte("payload")),
		Nonce:     "nonce-1",
	}
	signature := SignChunk(secret, fields)

	mutations := map[string]func(ChunkAuthFields) ChunkAuthFields{
		"file_id": func(f ChunkAuthFields) ChunkAuthFields {
			f.FileID = "file-def"
			return f
		},
		"file_version": func(f ChunkAuthFields) ChunkAuthFields {
			f.FileVersion = "v2"
			return f
		},
		"session_id": func(f ChunkAuthFields) ChunkAuthFields {
			f.SessionID = "session-2"
			return f
		},
		"chunk_index": func(f ChunkAuthFields) ChunkAuthFields {
			f.Index = 8
			return f
		},
		"offset": func(f ChunkAuthFields) ChunkAuthFields {
			f.Offset = 2048
			return f
		},
		"size": func(f ChunkAuthFields) ChunkAuthFields {
			f.Size = 256
			return f
		},
		"blake3_hash": func(f ChunkAuthFields) ChunkAuthFields {
			f.Hash = BLAKE3Hex([]byte("tampered"))
			return f
		},
		"nonce": func(f ChunkAuthFields) ChunkAuthFields {
			f.Nonce = "nonce-2"
			return f
		},
	}

	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			if VerifyChunkSignature(secret, mutate(fields), signature) {
				t.Fatalf("expected changed %s to invalidate HMAC", name)
			}
		})
	}
}

func TestInvalidHMACRejection(t *testing.T) {
	secret := []byte("dev-secret")
	fields := ChunkAuthFields{
		FileID:    "file-abc",
		SessionID: "session-1",
		Index:     7,
		Offset:    1024,
		Size:      512,
		Hash:      BLAKE3Hex([]byte("payload")),
		Nonce:     "nonce-1",
	}
	signature := SignChunk(secret, fields)

	fields.Index = 8
	if VerifyChunkSignature(secret, fields, signature) {
		t.Fatal("expected changed chunk index to invalidate HMAC")
	}
	if VerifyChunkSignature([]byte("wrong-secret"), fields, signature) {
		t.Fatal("expected wrong secret to invalidate HMAC")
	}
}
