package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"
)

func record(t *testing.T, id, agent string, status KeyStatus, start, end time.Time) PublicKeyRecord {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return PublicKeyRecord{KeyID: id, AgentID: agent, PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: start, ExpiresAt: end, Status: status}
}

func TestKeyRotationOverlapRevocationExpiryAndIdentityBinding(t *testing.T) {
	now := time.Now().UTC()
	old := record(t, "old", "agent-a", KeyRotated, now.Add(-time.Hour), now.Add(time.Minute))
	newKey := record(t, "new", "agent-a", KeyActive, now.Add(-time.Minute), now.Add(time.Hour))
	revoked := record(t, "revoked", "agent-a", KeyRevoked, now.Add(-time.Hour), now.Add(time.Hour))
	expired := record(t, "expired", "agent-a", KeyExpired, now.Add(-time.Hour), now.Add(-time.Minute))
	ring, err := New(File{Version: 1, Keys: []PublicKeyRecord{old, newKey, revoked, expired}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ring.PublicKey("agent-a", "old", now); err != nil {
		t.Fatal("rotation overlap old key rejected")
	}
	if _, err := ring.PublicKey("agent-a", "new", now); err != nil {
		t.Fatal("new key rejected")
	}
	if _, err := ring.PublicKey("agent-b", "new", now); err == nil {
		t.Fatal("cross-Agent key accepted")
	}
	if _, err := ring.PublicKey("agent-a", "revoked", now); err == nil {
		t.Fatal("revoked key accepted")
	}
	if _, err := ring.PublicKey("agent-a", "expired", now); err == nil {
		t.Fatal("expired key accepted")
	}
	if _, err := ring.PublicKey("agent-a", "old", now.Add(2*time.Minute)); err == nil {
		t.Fatal("retired old key accepted")
	}
}

func TestKeyringConcurrentVerification(t *testing.T) {
	now := time.Now().UTC()
	entry := record(t, "key", "agent", KeyActive, now.Add(-time.Minute), now.Add(time.Hour))
	ring, _ := New(File{Version: 1, Keys: []PublicKeyRecord{entry}})
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ring.PublicKey("agent", "key", now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

func TestReplayVerifierSessionAndNonceBinding(t *testing.T) {
	now := time.Now()
	v := NewReplayVerifier(time.Minute, 10)
	if err := v.ValidateTimestampAndNonce("a", "k", "n", "s1", now, now); err != nil {
		t.Fatal(err)
	}
	if err := v.ValidateTimestampAndNonce("a", "k", "n", "s1", now, now); err != ErrReplay {
		t.Fatal("same-session replay accepted")
	}
	if err := v.ValidateTimestampAndNonce("a", "k", "n", "s2", now, now); err != nil {
		t.Fatal("session-scoped nonce incorrectly rejected")
	}
}

func TestAtomicReloadRevocationRotationMalformedRetentionAndHistoricValidity(t *testing.T) {
	now := time.Now().UTC()
	publicOld, _, _ := ed25519.GenerateKey(rand.Reader)
	publicNew, _, _ := ed25519.GenerateKey(rand.Reader)
	old := PublicKeyRecord{KeyID: "old", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(publicOld), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: KeyActive}
	ring, err := New(File{Version: KeyringVersion, Generation: 1, Keys: []PublicKeyRecord{old}})
	if err != nil {
		t.Fatal(err)
	}
	revoked := old
	revoked.Status = KeyRevoked
	revoked.RevokedAt = now.Add(time.Second)
	rotated := PublicKeyRecord{KeyID: "new", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(publicNew), ActivatedAt: now, ExpiresAt: now.Add(2 * time.Hour), Status: KeyActive}
	candidate, _ := New(File{Version: KeyringVersion, Generation: 2, Keys: []PublicKeyRecord{revoked, rotated}})
	if err := ring.Replace(candidate); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.PublicKey("agent", "new", now.Add(2*time.Second)); err != nil {
		t.Fatal("rotated key not activated after reload")
	}
	if _, err := ring.PublicKey("agent", "old", now.Add(2*time.Second)); err == nil {
		t.Fatal("revoked key accepted after reload")
	}
	if _, err := ring.PublicKey("agent", "old", now); err != nil {
		t.Fatal("historic pre-revocation message incorrectly rejected")
	}
	path := t.TempDir() + "/keyring.json"
	if err := os.WriteFile(path, []byte(`{"version":1,"generation":3,"keys":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if malformed, err := Load(path); err == nil || malformed != nil {
		t.Fatal("malformed candidate loaded")
	}
	if _, err := ring.PublicKey("agent", "new", now.Add(2*time.Second)); err != nil {
		t.Fatal("malformed reload displaced valid snapshot")
	}
	data, _ := json.Marshal(File{Version: KeyringVersion, Generation: 1, Keys: []PublicKeyRecord{old}})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	downgrade, _ := Load(path)
	if err := ring.Replace(downgrade); err == nil {
		t.Fatal("generation downgrade accepted")
	}
}

func TestConcurrentAtomicReloadAndVerification(t *testing.T) {
	now := time.Now().UTC()
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	entry := PublicKeyRecord{KeyID: "key", AgentID: "agent", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: KeyActive}
	ring, _ := New(File{Version: KeyringVersion, Generation: 1, Keys: []PublicKeyRecord{entry}})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if _, err := ring.PublicKey("agent", "key", now); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for generation := uint64(2); generation < 20; generation++ {
		candidate, _ := New(File{Version: KeyringVersion, Generation: generation, Keys: []PublicKeyRecord{entry}})
		if err := ring.Replace(candidate); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}
