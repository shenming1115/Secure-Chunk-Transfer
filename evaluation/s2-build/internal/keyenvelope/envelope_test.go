package keyenvelope

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func x25519Pair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key.PublicKey().Bytes(), key.Bytes()
}

func envelopeBinding(now time.Time) Binding {
	return Binding{SessionID: "session-a", ManifestID: "manifest-a", ManifestBindingDigest: "digest-a", FileID: "file-a", FileVersion: "7", SenderKeyID: "sender-key", ReceiverID: "receiver-a", ReceiverKeyID: "receiver-key", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
}

func TestEnvelopeUnwrapBindingsTamperExpiryAndNoPlaintextLeakage(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	publicKey, privateKey := x25519Pair(t)
	dataKey := bytes.Repeat([]byte{0x5a}, 32)
	binding := envelopeBinding(now)
	envelope, err := WrapKey(dataKey, publicKey, binding)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := UnwrapKey(envelope, privateKey, binding, now.Add(time.Second))
	if err != nil || !bytes.Equal(unwrapped, dataKey) {
		t.Fatalf("unwrap failed: %v", err)
	}
	encoded, _ := json.Marshal(envelope)
	if bytes.Contains(encoded, dataKey) || bytes.Contains(encoded, []byte(base64.RawURLEncoding.EncodeToString(dataKey))) || bytes.Contains(encoded, []byte(base64.RawStdEncoding.EncodeToString(dataKey))) {
		t.Fatal("plaintext session key leaked into envelope JSON")
	}
	_, wrongPrivate := x25519Pair(t)
	if _, err := UnwrapKey(envelope, wrongPrivate, binding, now); err == nil {
		t.Fatal("wrong Receiver private key accepted")
	}
	tampered := envelope
	ciphertext, _ := base64.RawURLEncoding.DecodeString(tampered.Ciphertext)
	ciphertext[0] ^= 1
	tampered.Ciphertext = base64.RawURLEncoding.EncodeToString(ciphertext)
	if _, err := UnwrapKey(tampered, privateKey, binding, now); err == nil {
		t.Fatal("altered ciphertext accepted")
	}
	for name, mutate := range map[string]func(*Binding){
		"session": func(b *Binding) { b.SessionID = "other" }, "manifest": func(b *Binding) { b.ManifestID = "other" },
		"digest": func(b *Binding) { b.ManifestBindingDigest = "other" }, "file": func(b *Binding) { b.FileID = "other" },
		"receiver":      func(b *Binding) { b.ReceiverID = "receiver-b" },
		"creation-time": func(b *Binding) { b.CreatedAt = b.CreatedAt.Add(time.Second) },
		"expiry-time":   func(b *Binding) { b.ExpiresAt = b.ExpiresAt.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := binding
			mutate(&wrong)
			if _, err := UnwrapKey(envelope, privateKey, wrong, now); err == nil {
				t.Fatal("cross-binding replay accepted")
			}
		})
	}
	if _, err := UnwrapKey(envelope, privateKey, binding, binding.ExpiresAt); err == nil {
		t.Fatal("expired envelope accepted")
	}
}

func TestReceiverKeyRotationOverlapAndRetirement(t *testing.T) {
	now := time.Now().UTC()
	oldPublic, oldPrivate := x25519Pair(t)
	newPublic, newPrivate := x25519Pair(t)
	record := func(id string, status KeyStatus, public, private []byte, expiry time.Time) PrivateKeyRecord {
		return PrivateKeyRecord{PublicKeyRecord: PublicKeyRecord{KeyID: id, ReceiverID: "receiver", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: expiry, Status: status}, PrivateKey: base64.RawStdEncoding.EncodeToString(private)}
	}
	ring, err := NewPrivate(PrivateFile{Version: KeyringVersion, Generation: 1, Keys: []PrivateKeyRecord{record("old", KeyRotated, oldPublic, oldPrivate, now.Add(time.Minute)), record("new", KeyActive, newPublic, newPrivate, now.Add(time.Hour))}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.PrivateKey("receiver", "old", now); err != nil {
		t.Fatal("overlap old key rejected")
	}
	if _, err := ring.PrivateKey("receiver", "new", now); err != nil {
		t.Fatal("new key rejected")
	}
	if _, err := ring.PrivateKey("receiver", "old", now.Add(2*time.Minute)); err == nil {
		t.Fatal("retired key accepted")
	}
}
