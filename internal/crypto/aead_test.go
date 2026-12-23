package transfercrypto

import (
	"bytes"
	"testing"
)

func TestXChaChaChunkBindingAndTamperResistance(t *testing.T) {
	key, _ := GenerateDataKey()
	nonce, _ := GenerateXNonce()
	fields := ChunkAADFields{ManifestID: "m", SessionID: "s", FileID: "f", FileVersion: "1", ChunkIndex: 3, Offset: 99, PlaintextSize: 14}
	plain := []byte("secret payload")
	ciphertext, err := EncryptChunk(key, nonce, plain, fields)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, plain) {
		t.Fatal("ciphertext leaked plaintext")
	}
	got, err := DecryptChunk(key, nonce, ciphertext, fields)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip failed: %v", err)
	}

	tampered := append([]byte(nil), ciphertext...)
	tampered[0] ^= 1
	wrongKey, _ := GenerateDataKey()
	wrongNonce := append([]byte(nil), nonce...)
	wrongNonce[0] ^= 1
	wrongIndex := fields
	wrongIndex.ChunkIndex++
	wrongSession := fields
	wrongSession.SessionID = "replayed-session"
	for name, tc := range map[string]struct {
		key, nonce, data []byte
		fields           ChunkAADFields
	}{
		"ciphertext": {key, nonce, tampered, fields}, "wrong-key": {wrongKey, nonce, ciphertext, fields},
		"wrong-nonce": {key, wrongNonce, ciphertext, fields}, "wrong-index": {key, nonce, ciphertext, wrongIndex},
		"cross-session-replay": {key, nonce, ciphertext, wrongSession},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecryptChunk(tc.key, tc.nonce, tc.data, tc.fields); err == nil {
				t.Fatal("authentication unexpectedly succeeded")
			}
		})
	}
}

func TestErasureAADRejectsWrongShardGroupAndRole(t *testing.T) {
	key, _ := GenerateDataKey()
	nonce, _ := GenerateXNonce()
	fields := ChunkAADFields{ManifestID: "m", SessionID: "s", FileID: "f", FileVersion: "1", ChunkIndex: 4, Offset: 100, PlaintextSize: 8, StorageProfile: "erasure-coded", GroupID: 2, ShardIndex: 1, ShardRole: "data", DataShards: 4, ParityShards: 2, OriginalGroupSize: 29, OriginalShardSize: 8, GroupHash: "group"}
	ciphertext, _ := EncryptChunk(key, nonce, []byte("12345678"), fields)
	for name, mutate := range map[string]func(*ChunkAADFields){"group": func(v *ChunkAADFields) { v.GroupID++ }, "shard": func(v *ChunkAADFields) { v.ShardIndex++ }, "role": func(v *ChunkAADFields) { v.ShardRole = "parity" }, "session": func(v *ChunkAADFields) { v.SessionID = "other" }} {
		t.Run(name, func(t *testing.T) {
			changed := fields
			mutate(&changed)
			if _, err := DecryptChunk(key, nonce, ciphertext, changed); err == nil {
				t.Fatal("wrong erasure identity accepted")
			}
		})
	}
}
