package batch

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/agent"
	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

type secureFixture struct {
	fixture
	options  SecurityOptions
	policy   *SecurityPolicy
	agentKey ed25519.PrivateKey
}

func newSecureFixture(t *testing.T, version int, names map[string]string, reuse bool) secureFixture {
	t.Helper()
	root := t.TempDir()
	f := secureFixture{fixture: fixture{root: root, source: filepath.Join(root, "source"), state: filepath.Join(root, "state"), dest: filepath.Join(root, "dest"), secret: []byte("private-secure-batch-fixture-secret")}}
	if err := os.Mkdir(f.source, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range names {
		file := filepath.Join(f.source, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	makeIdentity := func(id, keyID string) (*identity.Keyring, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ring, err := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: id, KeyID: keyID, PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(2 * time.Hour), Status: identity.KeyActive}}})
		if err != nil {
			t.Fatal(err)
		}
		return ring, priv
	}
	f.options.CoordinatorKeys, f.options.CoordinatorSigningKey = makeIdentity("coordinator", "coordinator-key")
	f.options.ReceiverEvidenceKeys, f.options.ReceiverSigningKey = makeIdentity("receiver", "receiver-evidence-key")
	f.options.AgentKeys, f.agentKey = makeIdentity("agent", "agent-key")
	f.options.SenderWrapKey = bytes.Repeat([]byte{123}, 32)
	f.options.CapabilityVerifier = capability.NewVerifier(f.options.CoordinatorKeys, f.options.AgentKeys, 1000)
	f.options.CapabilityIssuer = &capability.Issuer{IssuerID: "coordinator", KeyID: "coordinator-key", PrivateKey: f.options.CoordinatorSigningKey, TTL: time.Minute}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record := keyenvelope.PublicKeyRecord{ReceiverID: "receiver", KeyID: "receiver-envelope-key", PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(2 * time.Hour), Status: keyenvelope.KeyActive}
	f.options.ReceiverPublicKeys, err = keyenvelope.NewPublic(keyenvelope.PublicFile{Version: 1, Keys: []keyenvelope.PublicKeyRecord{record}})
	if err != nil {
		t.Fatal(err)
	}
	f.options.ReceiverPrivateKeys, err = keyenvelope.NewPrivate(keyenvelope.PrivateFile{Version: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: record, PrivateKey: base64.RawStdEncoding.EncodeToString(private.Bytes())}}})
	if err != nil {
		t.Fatal(err)
	}
	f.policy = &SecurityPolicy{CoordinatorID: "coordinator", CoordinatorKeyID: "coordinator-key", ReceiverID: "receiver", ReceiverEvidenceKeyID: "receiver-evidence-key", ReceiverEnvelopeKeyID: "receiver-envelope-key", RequireAgentSignatures: true, RequireProvenanceV2: true, RequireCapabilities: true, AllowIncrementalReuse: reuse}
	profile := manifest.StorageProfileReplicated
	if version == 4 {
		profile = manifest.StorageProfileErasureCoded
	}
	f.plan, err = Prepare(context.Background(), PrepareOptions{SourceRoot: f.source, StateRoot: f.state, ChunkSize: 4, ManifestVersion: version, EncryptChunks: true, StorageProfile: profile, VerificationMode: manifest.VerificationMerkleRoot, ErasureProfile: erasure.Profile{DataShards: 2, ParityShards: 1}, Security: f.options, SecurityPolicy: f.policy}, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSecurePlanRejectsHMACAuthorizedSubstitutionAndDowngrade(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{"a": "alpha", "nested/b": "bravo"}, false)
	if _, err := Load(f.state, f.secret, f.options); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(f.state, f.secret); err == nil {
		t.Fatal("signed plan accepted without independent Coordinator trust")
	}
	mutations := []func(*Plan){func(p *Plan) { p.Entries = p.Entries[:1] }, func(p *Plan) { p.Entries[0].RelativePath = "replaced" }, func(p *Plan) { p.BatchID = "foreign-batch" }, func(p *Plan) { p.Security.ReceiverID = "impostor" }, func(p *Plan) { p.Security.RequireProvenanceV2 = false }, func(p *Plan) { p.Version = Version; p.Security = nil; p.Signature = "" }}
	for i, mutate := range mutations {
		data, _ := json.Marshal(f.plan)
		var p Plan
		_ = json.Unmarshal(data, &p)
		mutate(&p)
		p.MAC = planMAC(&p, f.secret)
		if err := storageutil.WriteJSON(filepath.Join(f.state, "batch.json"), ".test-", &p); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(f.state, f.secret, f.options); err == nil {
			t.Fatalf("HMAC holder forged mutation %d", i)
		}
	}
	if err := storageutil.WriteJSON(filepath.Join(f.state, "batch.json"), ".test-", f.plan); err != nil {
		t.Fatal(err)
	}
	if _, err := ServeMissingReceiver(f); err == nil {
		t.Fatal("nil private Receiver keyring accepted")
	}
}
func ServeMissingReceiver(f secureFixture) (bool, error) {
	o := f.options
	o.ReceiverPrivateKeys = nil
	return false, validateReceiverSecurity(f.plan, o)
}

func TestSecureBatchEncryptedSenderResumeAndRealProvenance(t *testing.T) {
	for _, version := range []int{3, 4} {
		t.Run(string(rune('0'+version)), func(t *testing.T) {
			f := newSecureFixture(t, version, map[string]string{"a": "encrypted authenticated batch bytes"}, false)
			e := f.plan.Entries[0]
			m, err := LoadFile(f.state, e, f.secret)
			if err != nil {
				t.Fatal(err)
			}
			bundle := filepath.Join(f.state, "files", e.TaskID, "sender.resume.json")
			src := filepath.Join(f.source, "a")
			restored, key, err := sender.LoadResumeState(bundle, src, f.options.SenderWrapKey)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			again, keyAgain, err := sender.LoadResumeState(bundle, src, f.options.SenderWrapKey)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(keyAgain)
			if manifest.IdentityDigest(restored) != e.ManifestDigest || again.SessionID != restored.SessionID || !bytes.Equal(key, keyAgain) {
				t.Fatal("restart regenerated authenticated identity or data key")
			}
			publicPlan, _ := json.Marshal(f.plan)
			publicManifest, _ := json.Marshal(m)
			stored, _ := os.ReadFile(bundle)
			for _, data := range [][]byte{publicPlan, publicManifest, stored} {
				if bytes.Contains(data, []byte(base64.RawStdEncoding.EncodeToString(key))) || bytes.Contains(data, []byte(base64.RawURLEncoding.EncodeToString(key))) {
					t.Fatal("data key exposed in public or recovery artifact")
				}
			}
			options := sender.ServerOptions{RequireCapabilities: true, CapabilityVerifier: f.options.CapabilityVerifier}
			ss, err := sender.NewSecureServerWithOptions(src, m, key, options)
			if err != nil {
				t.Fatal(err)
			}
			defer ss.Close()
			sh := httptest.NewServer(ss.Handler())
			defer sh.Close()
			if err := os.Mkdir(f.dest, 0700); err != nil {
				t.Fatal(err)
			}
			rs, err := receiver.NewStoreWithOptions(filepath.Join(f.dest, "a"), f.secret, receiver.StoreOptions{ReceiverID: "receiver", ReceiverPrivateKeyring: f.options.ReceiverPrivateKeys, RequireKeyEnvelope: true, AgentPublicKeyring: f.options.AgentKeys, RequireAgentSignatures: true, RequireProvenanceV2: true, EvidenceKeyID: "receiver-evidence-key", EvidenceSigningKey: f.options.ReceiverSigningKey, CapabilityVerifier: f.options.CapabilityVerifier, RequireCapabilities: true}, m)
			if err != nil {
				t.Fatal(err)
			}
			defer rs.Close()
			rh := httptest.NewServer(rs.Handler())
			defer rh.Close()
			runtime, err := NewSecurityRuntime(f.plan, f.options)
			if err != nil {
				t.Fatal(err)
			}
			config, err := runtime.ConfigureConfig(scheduler.DefaultConfig())
			if err != nil {
				t.Fatal(err)
			}
			state := scheduler.NewStateWithConfig(m.TotalChunks, 3, time.Second, config)
			if err := runtime.ConfigureState(state, m); err != nil {
				t.Fatal(err)
			}
			state.ConfigurePlacement(m)
			state.RegisterHeartbeat(protocol.AgentHeartbeat{AgentID: "agent", AgentKeyID: "agent-key", Status: "ready", Timestamp: time.Now()}, time.Now())
			worker := agent.NewWorker("agent", http.DefaultClient)
			worker.SetAgentIdentity("agent-key", f.agentKey)
			worker.EvidenceProvenanceV2 = true
			for index, chunk := range m.Chunks {
				if version == 4 && chunk.ShardIndex >= 2 {
					continue
				}
				attempt, ok := state.MarkPublishedTo(index, "agent", time.Now())
				if !ok {
					t.Fatal("assignment failed")
				}
				task := makeTask(&fileRun{Entry: e, Manifest: m, State: state}, index, attempt, "agent", sh.URL+"/../", rh.URL+"/../", f.secret)
				task.SenderURL = sh.URL
				task.ReceiverURL = rh.URL
				if err := runtime.AuthorizeTask(state, m, &task, time.Now()); err != nil {
					t.Fatal(err)
				}
				result := worker.ProcessTask(context.Background(), task)
				if result.Status != protocol.ResultCompleted {
					t.Fatalf("secure upload failed: %+v", result)
				}
				if err := runtime.ValidateResult(result, m, time.Now()); err != nil {
					t.Fatal(err)
				}
				if err := state.ApplyVerifiedResult(result, m, f.secret, time.Now()); err != nil {
					t.Fatalf("independent Receiver/Agent provenance rejected: %v %+v", err, result)
				}
				if err := runtime.ValidateResult(result, m, time.Now()); err == nil {
					t.Fatal("signed result replay accepted")
				}
			}
			status, ok := rs.SessionStatus(m.SessionID)
			if !ok {
				t.Fatal("no status")
			}
			if err := ValidateFileStatus(status, m, f.secret, true); err != nil {
				t.Fatal(err)
			}
			if version == 4 && len(status.VerifiedChunks) >= m.TotalChunks {
				t.Fatal("v4 falsely claimed reconstructed parity was uploaded")
			}
			if version == 4 {
				if err := rs.Close(); err != nil {
					t.Fatal(err)
				}
				shards, err := filepath.Glob(filepath.Join(f.dest, "a.verified-shards", "*", "*.bin"))
				if err != nil || len(shards) == 0 {
					t.Fatal("real shard files missing before restart", err)
				}
				for _, shard := range shards {
					if err := os.Remove(shard); err != nil {
						t.Fatal(err)
					}
				}
				rs, err = receiver.NewStoreWithOptions(filepath.Join(f.dest, "a"), f.secret, receiver.StoreOptions{ReceiverID: "receiver", ReceiverPrivateKeyring: f.options.ReceiverPrivateKeys, RequireKeyEnvelope: true, AgentPublicKeyring: f.options.AgentKeys, RequireAgentSignatures: true, RequireProvenanceV2: true, EvidenceKeyID: "receiver-evidence-key", EvidenceSigningKey: f.options.ReceiverSigningKey, CapabilityVerifier: f.options.CapabilityVerifier, RequireCapabilities: true}, m)
				if err != nil {
					t.Fatal(err)
				}
				defer rs.Close()
				status, _ = rs.SessionStatus(m.SessionID)
				if len(status.VerifiedChunks) != 0 || !status.FinalFileVerified {
					t.Fatal("restart invented uploads or forgot verified published plaintext")
				}
				if err := ValidateFileStatus(status, m, f.secret, true); err != nil {
					t.Fatal("published plaintext required redundant shard retransmission", err)
				}
				wrapped, err := NewIncrementalHandler(IncrementalHandlerOptions{Plan: f.plan, Entry: e, Manifest: m, DestinationRoot: f.dest, ReceiverID: "receiver", Secret: f.secret, Handler: rs.Handler(), Status: rs.SessionStatus})
				if err != nil {
					t.Fatal(err)
				}
				mux := http.NewServeMux()
				mux.Handle("/files/"+e.TaskID+"/", http.StripPrefix("/files/"+e.TaskID, wrapped))
				restarted := httptest.NewServer(mux)
				defer restarted.Close()
				fresh, err := fetchStatus(context.Background(), http.DefaultClient, restarted.URL, e)
				if err != nil {
					t.Fatal(err)
				}
				reused, err := verifyFreshStatus(f.plan, e, fresh, f.secret)
				if err != nil || reused {
					t.Fatal("previous published content incorrectly claimed cross-batch reuse", err)
				}
				if err := reconcileFileState(state, m, fresh.SessionStatus, f.secret, 3, time.Now()); err != nil {
					t.Fatal(err)
				}
				completed, _, failed := state.Counts()
				if completed != m.TotalChunks || failed != 0 || !state.FinalFileVerified {
					t.Fatal("published final restart created retransmission work")
				}
			}
			source := map[string]AttestationSource{e.TaskID: {Manifest: m, Status: func() (receiver.SessionStatus, bool) { return rs.SessionStatus(m.SessionID) }}}
			handler, err := NewAttestationHandler(f.plan, f.dest, source, f.secret, f.options)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.Handle("/batch/attestation", handler)
			ah := httptest.NewServer(mux)
			defer ah.Close()
			att, err := FetchAttestation(context.Background(), http.DefaultClient, ah.URL, f.plan, f.secret, f.options)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyBatchAttestation(f.plan, att, f.secret, f.options, "", time.Now().Add(3*time.Hour)); err != nil {
				t.Fatal("historical receipt rejected", err)
			}
			if err := os.WriteFile(filepath.Join(f.dest, "a"), []byte("tampered current destination bytes"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := FetchAttestation(context.Background(), http.DefaultClient, ah.URL, f.plan, f.secret, f.options); err == nil {
				t.Fatal("cached final marker signed after target changed")
			}
		})
	}
}

func TestReceiverAttestationExactCoverageIdentityAndReplay(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{"a": "alpha", "b": "bravo"}, true)
	sources := map[string]AttestationSource{}
	if err := os.Mkdir(f.dest, 0700); err != nil {
		t.Fatal(err)
	}
	for _, e := range f.plan.Entries {
		m, err := LoadFile(f.state, e, f.secret)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(f.source, e.RelativePath))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.dest, e.RelativePath), data, 0600); err != nil {
			t.Fatal(err)
		}
		sources[e.TaskID] = AttestationSource{Manifest: m, Reused: true, Status: func() (receiver.SessionStatus, bool) {
			return existingContentStatus(m, f.secret, time.Now(), f.plan.ExpiresAt), true
		}}
	}
	handler, err := NewAttestationHandler(f.plan, f.dest, sources, f.secret, f.options)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/batch/attestation", handler)
	server := httptest.NewServer(mux)
	defer server.Close()
	att, err := FetchAttestation(context.Background(), http.DefaultClient, server.URL, f.plan, f.secret, f.options)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*BatchAttestation){func(a *BatchAttestation) { a.Files = a.Files[:1] }, func(a *BatchAttestation) { a.Files[0], a.Files[1] = a.Files[1], a.Files[0] }, func(a *BatchAttestation) { a.ReceiverID = "fake" }, func(a *BatchAttestation) { a.BatchID = "other" }, func(a *BatchAttestation) { a.Files[0].Entry.RelativePath = "other" }, func(a *BatchAttestation) { a.Challenge = strings.Repeat("b", 64) }}
	for i, mutate := range mutations {
		data, _ := json.Marshal(att)
		var a BatchAttestation
		_ = json.Unmarshal(data, &a)
		mutate(&a)
		if err := VerifyBatchAttestation(f.plan, &a, f.secret, f.options, att.Challenge, time.Now()); err == nil {
			t.Fatalf("attestation mutation %d accepted", i)
		}
	}
	if err := VerifyBatchAttestation(f.plan, att, f.secret, SecurityOptions{}, att.Challenge, time.Now()); err == nil {
		t.Fatal("missing Receiver trust accepted")
	}
	req := attestationRequest{BatchID: f.plan.BatchID, PlanDigest: f.plan.Digest(), Challenge: att.Challenge, RequestedAt: time.Now()}
	req.MAC = attestationRequestMAC(req, f.secret)
	data, _ := json.Marshal(req)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("POST", "/batch/attestation", bytes.NewReader(data)))
	if response.Code != http.StatusConflict {
		t.Fatalf("used challenge accepted: %d", response.Code)
	}
}

func TestSecureEmptySnapshotDoesNotDeleteDestination(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{}, true)
	if len(f.plan.Entries) != 0 {
		t.Fatal("empty source not empty plan")
	}
	if _, err := Load(f.state, f.secret, f.options); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.dest, 0700); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(f.dest, "keep-existing")
	if err := os.WriteFile(kept, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := NewAttestationHandler(f.plan, f.dest, map[string]AttestationSource{}, f.secret, f.options)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/batch/attestation", handler)
	server := httptest.NewServer(mux)
	defer server.Close()
	att, err := FetchAttestation(context.Background(), http.DefaultClient, server.URL, f.plan, f.secret, f.options)
	if err != nil {
		t.Fatal(err)
	}
	if len(att.Files) != 0 {
		t.Fatal("empty attestation invented a task")
	}
	data, err := os.ReadFile(kept)
	if err != nil || string(data) != "keep" {
		t.Fatal("empty snapshot deleted destination")
	}
}

func TestV4AuthenticatedStatusRejectsInconsistentGroupAndSatisfaction(t *testing.T) {
	f := newSecureFixture(t, 4, map[string]string{"a": "abcdefgh"}, true)
	m, err := LoadFile(f.state, f.plan.Entries[0], f.secret)
	if err != nil {
		t.Fatal(err)
	}
	good := existingContentStatus(m, f.secret, time.Now(), f.plan.ExpiresAt)
	if err := ValidateFileStatusWithReuse(good, m, f.secret, true, true); err != nil {
		t.Fatal(err)
	}
	partial := good
	partial.FinalFileVerified = false
	partial.Lifecycle = "active"
	partial.ActualFinalFileHash = ""
	partial.Signature = transfercrypto.SignStatus(f.secret, partial.AuthFields())
	if err := ValidateFileStatus(partial, m, f.secret, false); err == nil {
		t.Fatal("incomplete plaintext mistaken for authenticated shard reconstruction")
	}
	mutations := []func(*receiver.SessionStatus){func(s *receiver.SessionStatus) { s.ErasureGroups[0].VerifiedShards = 2 }, func(s *receiver.SessionStatus) { s.ErasureGroups[0].Reconstructed = false }, func(s *receiver.SessionStatus) { s.SatisfiedChunks = s.SatisfiedChunks[:2]; s.CompletedChunks = 2 }, func(s *receiver.SessionStatus) { s.VerifiedChunks = []int{0}; s.ErasureGroups[0].VerifiedShards = 0 }}
	for i, mutate := range mutations {
		data, _ := json.Marshal(good)
		var s receiver.SessionStatus
		_ = json.Unmarshal(data, &s)
		mutate(&s)
		s.Signature = transfercrypto.SignStatus(f.secret, s.AuthFields())
		if err := ValidateFileStatusWithReuse(s, m, f.secret, true, true); err == nil {
			t.Fatalf("malformed authenticated erasure status %d accepted", i)
		}
	}
}

func TestSecureMissingConfigurationFailsClosedWithoutPanic(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{"a": "alpha"}, false)
	cases := []struct {
		name   string
		mutate func(*SecurityOptions)
	}{
		{"Coordinator trust", func(o *SecurityOptions) { o.CoordinatorKeys = nil }},
		{"Coordinator private", func(o *SecurityOptions) { o.CoordinatorSigningKey = nil }},
		{"Receiver evidence trust", func(o *SecurityOptions) { o.ReceiverEvidenceKeys = nil }},
		{"Receiver envelope trust", func(o *SecurityOptions) { o.ReceiverPublicKeys = nil }},
		{"Sender wrapping key", func(o *SecurityOptions) { o.SenderWrapKey = nil }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := f.options
			c.mutate(&o)
			_, err := prepareSecurityPolicy(PrepareOptions{ManifestVersion: 3, EncryptChunks: true, StorageProfile: manifest.StorageProfileReplicated, VerificationMode: manifest.VerificationMerkleRoot, Security: o, SecurityPolicy: f.policy})
			if err == nil {
				t.Fatal("missing security configuration silently accepted")
			}
		})
	}
	if _, err := NewSecurityRuntime(nil, f.options); err == nil {
		t.Fatal("nil plan accepted")
	}
	if _, err := NewAttestationHandler(nil, f.dest, nil, f.secret, f.options); err == nil {
		t.Fatal("nil attestation plan accepted")
	}
	if err := VerifyBatchAttestation(&Plan{Version: SecureVersion}, &BatchAttestation{}, f.secret, f.options, "", time.Now()); err == nil {
		t.Fatal("missing signed security policy accepted")
	}
}

func TestSecureReceiverRejectsWrongIdentityAndGeneratedShardCollisionBeforeOutput(t *testing.T) {
	t.Run("identity", func(t *testing.T) {
		f := newSecureFixture(t, 3, map[string]string{"a": "alpha"}, false)
		o := f.options
		o.ReceiverSigningKey = f.options.CoordinatorSigningKey
		err := ServeReceiver(context.Background(), ServeOptions{StateRoot: f.state, Root: f.dest, Listen: "127.0.0.1:0", Security: o}, f.secret)
		if err == nil {
			t.Fatal("foreign Receiver signing key accepted")
		}
		if _, err := os.Stat(f.dest); !os.IsNotExist(err) {
			t.Fatal("wrong Receiver identity created destination")
		}
	})
	t.Run("shard path", func(t *testing.T) {
		f := newSecureFixture(t, 4, map[string]string{"a": "alpha", "a.verified-shards/keep": "must not collide"}, false)
		err := ServeReceiver(context.Background(), ServeOptions{StateRoot: f.state, Root: f.dest, Listen: "127.0.0.1:0", Security: f.options}, f.secret)
		if err == nil || !strings.Contains(err.Error(), "collision") {
			t.Fatal("generated shard directory collided with authenticated destination", err)
		}
		if _, err := os.Stat(f.dest); !os.IsNotExist(err) {
			t.Fatal("collision modified destination before rejection")
		}
	})
}

func TestSignedBatchV2ManifestBoundaryPreservesLegacyCompatibility(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{"a": "alpha"}, false)
	policy := *f.policy
	policy.ReceiverEnvelopeKeyID = ""
	policy.RequireCapabilities = false
	state := filepath.Join(f.root, "secure-v2-state")
	p, err := Prepare(context.Background(), PrepareOptions{SourceRoot: f.source, StateRoot: state, ChunkSize: 4, ManifestVersion: 2, Security: f.options, SecurityPolicy: &policy}, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != SecureVersion || p.Entries[0].ManifestVersion != 2 || p.Entries[0].Encrypted {
		t.Fatal("v2 manifest security profile silently changed")
	}
	if _, err := Load(state, f.secret, f.options); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 5} {
		if _, err := prepareSecurityPolicy(PrepareOptions{ManifestVersion: version, Security: f.options, SecurityPolicy: &policy}); err == nil {
			t.Fatal("unknown advanced file manifest version accepted")
		}
	}
	legacy := newFixture(t, map[string]string{"a": "legacy"})
	if _, err := Load(legacy.state, legacy.secret); err != nil {
		t.Fatal("existing unsigned v2 plan reading regressed", err)
	}
	legacy.plan.Entries[0].Encrypted = true
	legacy.plan.MAC = planMAC(legacy.plan, legacy.secret)
	if err := storageutil.WriteJSON(filepath.Join(legacy.state, "batch.json"), ".test-", legacy.plan); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(legacy.state, legacy.secret); err == nil {
		t.Fatal("legacy metadata advertised ignored encryption")
	}
}

func TestSecureCapabilitiesRejectIncompatibleTransferBudgetBeforeDispatch(t *testing.T) {
	f := newSecureFixture(t, 3, map[string]string{"a": "alpha"}, false)
	r, err := NewSecurityRuntime(f.plan, f.options)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ValidateLeaseBudget(time.Second); err != nil {
		t.Fatal(err)
	}
	if err := r.ValidateLeaseBudget(time.Minute); err == nil {
		t.Fatal("task allowed to expire its security authorization under configured rate")
	}
	r.Options.CapabilityIssuer = &capability.Issuer{IssuerID: "coordinator", KeyID: "coordinator-key", PrivateKey: f.options.ReceiverSigningKey, TTL: time.Minute}
	if err := r.ValidateLeaseBudget(time.Second); err == nil {
		t.Fatal("foreign signing key admitted capability-bound tasks")
	}
}
