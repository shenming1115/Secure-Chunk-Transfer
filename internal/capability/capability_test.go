package capability

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/identity"
)

func testVerifier(t *testing.T, now time.Time) (*Issuer, *Verifier, identity.PublicKeyRecord) {
	t.Helper()
	issuerPublic, issuerPrivate, _ := ed25519.GenerateKey(rand.Reader)
	agentPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	issuerRecord := identity.PublicKeyRecord{KeyID: "issuer-key", AgentID: "coordinator", PublicKey: base64.RawStdEncoding.EncodeToString(issuerPublic), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	agentRecord := identity.PublicKeyRecord{KeyID: "agent-key", AgentID: "agent-a", PublicKey: base64.RawStdEncoding.EncodeToString(agentPublic), ActivatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}
	records := []identity.PublicKeyRecord{issuerRecord, agentRecord}
	ring, err := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: records})
	if err != nil {
		t.Fatal(err)
	}
	agents, _ := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{agentRecord}})
	return &Issuer{IssuerID: "coordinator", KeyID: "issuer-key", PrivateKey: issuerPrivate, TTL: time.Minute}, NewVerifier(ring, agents, 1000), agentRecord
}

func validContext() Context {
	return Context{AgentID: "agent-a", AgentKeyID: "agent-key", SessionID: "session", ManifestDigest: "manifest-digest", StorageProfile: "erasure-coded", GroupID: 2, ChunkIndex: 7, ShardIndex: 1, ShardRole: "data", AssignmentID: "assignment-1", Attempt: 1}
}

func TestScopedCapabilityValidationTamperExpiryReplayAndRevocation(t *testing.T) {
	now := time.Now().UTC()
	issuer, verifier, agentRecord := testVerifier(t, now)
	token, err := issuer.Issue(validContext(), []string{OperationFetch, OperationDeliver, OperationPublishResult}, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(token, "plaintext-secret-marker") {
		t.Fatal("capability leaked secret material")
	}
	if _, err := verifier.Validate(token, validContext(), OperationFetch, now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Validate(token, validContext(), OperationFetch, now, true); err == nil {
		t.Fatal("fetch replay accepted")
	}
	if _, err := verifier.Validate(token, validContext(), OperationDeliver, now, true); err != nil {
		t.Fatalf("independent permitted operation rejected: %v", err)
	}
	wrong := validContext()
	wrong.ChunkIndex++
	if _, err := verifier.Validate(token, wrong, OperationPublishResult, now, false); err == nil {
		t.Fatal("wrong chunk accepted")
	}
	if _, err := verifier.Validate(token, validContext(), OperationStore, now, false); err == nil {
		t.Fatal("authority escalation accepted")
	}
	if _, err := verifier.Validate(token+"A", validContext(), OperationPublishResult, now, false); err == nil {
		t.Fatal("tampered token accepted")
	}
	if _, err := verifier.Validate(token, validContext(), OperationPublishResult, now.Add(2*time.Minute), false); err == nil {
		t.Fatal("expired token accepted")
	}
	revoked := agentRecord
	revoked.Status = identity.KeyRevoked
	revoked.RevokedAt = now.Add(time.Second)
	candidate, _ := identity.New(identity.File{Version: identity.KeyringVersion, Generation: 2, Keys: []identity.PublicKeyRecord{revoked}})
	if err := verifier.Agents.Replace(candidate); err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Validate(token, validContext(), OperationPublishResult, now.Add(2*time.Second), false); err == nil {
		t.Fatal("revoked Agent capability accepted")
	}
	if _, err := verifier.ValidateAt(token, validContext(), OperationPublishResult, now, now.Add(2*time.Second), false); err != nil {
		t.Fatalf("historic pre-revocation capability rejected: %v", err)
	}
}

func TestCapabilityConcurrentReplayCache(t *testing.T) {
	now := time.Now().UTC()
	issuer, verifier, _ := testVerifier(t, now)
	token, _ := issuer.Issue(validContext(), []string{OperationFetch}, now)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := verifier.Validate(token, validContext(), OperationFetch, now, true); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("wanted exactly one replay-cache winner, got %d", successes.Load())
	}
}
