package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
)

type provenanceFixture struct {
	t                              *testing.T
	m                              *manifest.Manifest
	state                          *scheduler.State
	secret                         []byte
	keys                           map[string]ed25519.PrivateKey
	senderURL, receiverURL, output string
	source                         []byte
	client                         *http.Client
}

type provenanceTamperTransport struct{}

func (provenanceTamperTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		body = bytes.Replace(body, []byte("abcdefgh"), []byte("zbcdefgh"), 1)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return http.DefaultTransport.RoundTrip(req)
}

func TestProvenanceNetworkCorruptionCannotBlameHonestSigner(t *testing.T) {
	f := newProvenanceFixture(t)
	f.client = &http.Client{Transport: provenanceTamperTransport{}, Timeout: time.Second * 10}
	r := f.deliver(0, "agent", false)
	if r.Status != protocol.ResultRejected || r.Receipt == nil || r.Receipt.SourceAuthenticated || r.Receipt.Reason != string(protocol.RejectAgentIdentity) {
		t.Fatal("receiver attributed altered bytes to honest signer")
	}
	if err := f.apply(r); err != nil {
		t.Fatal(err)
	}
	v := f.state.Agents["agent"]
	if v.SecurityTrust != 1 || v.Quarantined || v.SecurityFailures != 0 || f.state.LastResultProvenance.AgentID != "" {
		t.Fatal("network corruption became Agent evidence")
	}
}

func newProvenanceFixture(t *testing.T) *provenanceFixture {
	t.Helper()
	f := &provenanceFixture{t: t, secret: []byte("provenance-test-secret-not-production"), keys: map[string]ed25519.PrivateKey{}, source: bytes.Repeat([]byte("abcdefgh"), 16)}
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	f.output = filepath.Join(dir, "out")
	if err := os.WriteFile(source, f.source, 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	f.m, err = manifest.GenerateFromFile(context.Background(), source, 8, "provenance-session", f.secret)
	if err != nil {
		t.Fatal(err)
	}
	records := []identity.PublicKeyRecord{}
	for _, id := range []string{"agent", "rescue"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[id] = priv
		records = append(records, identity.PublicKeyRecord{AgentID: id, KeyID: id + "-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour), Status: identity.KeyActive})
	}
	ring, err := identity.New(identity.File{Version: 1, Keys: records})
	if err != nil {
		t.Fatal(err)
	}
	ss, err := sender.NewServer(source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	sh := httptest.NewServer(ss.Handler())
	t.Cleanup(sh.Close)
	f.senderURL = sh.URL
	rs, err := receiver.NewStoreWithOptions(f.output, f.secret, receiver.StoreOptions{AgentPublicKeyring: ring, RequireAgentSignatures: true}, f.m)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rs.Close() })
	rh := httptest.NewServer(rs.Handler())
	t.Cleanup(rh.Close)
	f.receiverURL = rh.URL
	cfg := scheduler.DefaultConfig()
	cfg.PolicyVersion = "dual-trust-v4-provenance1"
	cfg.EnableAuthenticatedRepeatGate = true
	f.state = scheduler.NewStateWithConfig(f.m.TotalChunks, 8, time.Second, cfg)
	f.state.EvidenceKeyring = ring
	if err := f.state.SetPolicy(scheduler.PolicyDualTrustProvenance); err != nil {
		t.Fatal(err)
	}
	for id := range f.keys {
		f.state.RegisterAgent(id, "ready", time.Now())
	}
	return f
}

func (f *provenanceFixture) deliver(index int, id string, corrupt bool) protocol.ChunkResult {
	f.t.Helper()
	attempt, ok := f.state.MarkPublishedTo(index, id, time.Now())
	if !ok {
		f.t.Fatal("assignment refused")
	}
	task := protocol.ChunkTask{FileID: f.m.FileID, FileVersion: f.m.FileVersion, SessionID: f.m.SessionID, ManifestID: f.m.ManifestID, ManifestDigest: manifest.IdentityDigest(f.m), Attempt: attempt, SenderURL: f.senderURL, ReceiverURL: f.receiverURL, AgentHint: id, Chunk: f.m.Chunks[index]}
	task.AssignmentSignature = transfercrypto.SignAssignment(f.secret, transfercrypto.AssignmentAuthFields{FileID: task.FileID, FileVersion: task.FileVersion, SessionID: task.SessionID, ChunkIndex: index, Attempt: attempt, AssignedAgent: id})
	cfg := FaultConfig{}
	if corrupt {
		cfg.TamperRate = 1
	}
	w := NewWorkerWithFaults(id, f.client, NewFaultInjector(cfg, 24018566))
	w.SetAgentIdentity(id+"-key", f.keys[id])
	w.EvidenceProvenance = true
	return w.ProcessTask(context.Background(), task)
}
func (f *provenanceFixture) apply(r protocol.ChunkResult) error {
	return f.state.ApplyVerifiedResult(r, f.m, f.secret, time.Now())
}
func (f *provenanceFixture) sign(r *protocol.ChunkResult) {
	r.AgentSignature = transfercrypto.SignAgentResult(f.keys[r.AgentID], *r)
}

func (f *provenanceFixture) receiptMAC(r *protocol.ChunkResult) {
	x := r.Receipt
	x.Signature = transfercrypto.SignReceipt(f.secret, transfercrypto.ReceiptAuthFields{Version: x.ProtocolVersion, FileID: x.FileID, FileVersion: x.FileVersion, SessionID: x.SessionID, Index: x.ChunkIndex, Attempt: x.Attempt, AgentID: x.AgentID, Status: x.Status, Reason: x.Reason, Nonce: x.Nonce, Hash: x.BLAKE3Hash, FinalFileHash: x.FinalFileHash, FinalFileVerified: x.FinalFileVerified, ReconstructedGroup: x.ReconstructedGroup, SatisfiedChunks: x.SatisfiedChunks, ContentProof: x.ContentProof, ObservedPayloadHash: x.ObservedPayloadHash, SourceAuthenticated: x.SourceAuthenticated})
	f.sign(r)
}

func TestProvenanceMACIsNotSourceAuthentication(t *testing.T) {
	for _, kind := range []string{"legacy-receipt", "forged-content-proof", "proof-wrong-attempt", "metadata-claim-v1", "forged-source-flag"} {
		t.Run(kind, func(t *testing.T) {
			f := newProvenanceFixture(t)
			r := f.deliver(0, "agent", true)
			if r.Status != protocol.ResultRejected {
				t.Fatal("expected corruption rejection")
			}
			switch kind {
			case "legacy-receipt":
				r.Receipt.ProtocolVersion = 1
				r.Receipt.ContentProof = nil
				r.Receipt.ObservedPayloadHash = ""
				r.Receipt.SourceAuthenticated = false
			case "forged-content-proof":
				r.Receipt.ContentProof.Signature = "forged"
			case "proof-wrong-attempt":
				r.Receipt.ContentProof.Attempt++
			case "metadata-claim-v1":
				r.Receipt.ContentProof.ProtocolVersion = 1
				r.Receipt.ContentProof.Signature = transfercrypto.SignAgentDeliveryClaim(f.keys["agent"], *r.Receipt.ContentProof)
			case "forged-source-flag":
				r.Receipt.ContentProof = nil
				r.Receipt.SourceAuthenticated = true
			}
			f.receiptMAC(&r) // Even a valid shared MAC and signed reporting Agent are insufficient.
			before := f.state.Agents["agent"].SecurityTrust
			op := f.state.Agents["agent"].OperationalReliability
			if err := f.apply(r); err != nil {
				t.Fatal(err)
			}
			v := f.state.Agents["agent"]
			if v.SecurityTrust != before || v.OperationalReliability != op || v.SecurityFailures != 0 || v.HashMismatches != 0 || v.Quarantined || f.state.Chunks[0].State != scheduler.StatePending || f.state.LastResultProvenance.AgentID != "" {
				t.Fatal("ambiguous receipt attributed or retry lost")
			}
		})
	}
}

func TestProvenanceAdversarialVictimAndBindings(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*protocol.ChunkResult)
		resign bool
	}{
		{"missing-signature", func(r *protocol.ChunkResult) { r.AgentSignature = "" }, false},
		{"forged-signature", func(r *protocol.ChunkResult) { r.AgentSignature = "forged" }, false},
		{"missing-MAC", func(r *protocol.ChunkResult) { r.Receipt.Signature = "" }, true},
		{"bad-MAC", func(r *protocol.ChunkResult) { r.Receipt.Signature = "bad" }, true},
		{"session", func(r *protocol.ChunkResult) { r.SessionID = "wrong" }, true},
		{"manifest", func(r *protocol.ChunkResult) { r.ManifestDigest = "wrong" }, true},
		{"chunk", func(r *protocol.ChunkResult) { r.ChunkIndex++ }, true},
		{"attempt", func(r *protocol.ChunkResult) { r.Attempt++ }, true},
		{"assignment", func(r *protocol.ChunkResult) { r.AgentID = "rescue"; r.AgentKeyID = "rescue-key" }, true},
		{"receipt-binding", func(r *protocol.ChunkResult) { r.Receipt.Attempt++ }, true},
		{"source-signature", func(r *protocol.ChunkResult) { r.Receipt.ContentProof.Signature = "bad" }, true},
		{"receipt-downgrade", func(r *protocol.ChunkResult) { r.Receipt.ProtocolVersion = 1 }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvenanceFixture(t)
			r := f.deliver(0, "agent", false)
			if r.Status != protocol.ResultCompleted {
				t.Fatalf("fixture delivery: %s %s", r.Status, r.Error)
			}
			before := f.state.Agents["agent"].SecurityTrust
			op := f.state.Agents["agent"].OperationalReliability
			tc.mutate(&r)
			if tc.resign {
				f.sign(&r)
			}
			if err := f.apply(r); err == nil {
				t.Fatal("anomaly accepted")
			}
			victim := f.state.Agents["agent"]
			if victim.SecurityTrust != before || victim.OperationalReliability != op || victim.Quarantined || len(victim.SecurityEvidence) != 0 || len(f.state.ProcessedResults) != 0 {
				t.Fatal("victim penalized or forged result retained")
			}
		})
	}
	t.Run("10000-impersonations", func(t *testing.T) {
		f := newProvenanceFixture(t)
		r := f.deliver(0, "agent", false)
		before := f.state.Agents["agent"].SecurityTrust
		for i := 0; i < 10000; i++ {
			r.RequestID = fmt.Sprint(i)
			r.AgentSignature = "forged"
			if f.apply(r) == nil {
				t.Fatal("forgery accepted")
			}
		}
		v := f.state.Agents["agent"]
		if v.SecurityTrust != before || v.Quarantined || len(v.SecurityEvidence) > 0 || len(f.state.ProcessedResults) > 0 || len(f.state.Agents) != 2 || f.state.UnattributedResults != 10000 {
			t.Fatal("flood mutated victim or retained state")
		}
	})
}

func TestProvenanceRealComponentsCorruptionRecoveryAudit(t *testing.T) {
	started := time.Now()
	f := newProvenanceFixture(t)
	path := filepath.Join(t.TempDir(), "events.jsonl")
	retained := os.Getenv("CP2_PROVENANCE_EVIDENCE_DIR")
	if retained != "" {
		if err := os.Mkdir(retained, 0700); err != nil {
			t.Fatal(err)
		}
		path = filepath.Join(retained, "events.jsonl")
	}
	auditKey := []byte("audit-test-key-do-not-log")
	recorder, err := metrics.NewRecorderWithKey(path, auditKey)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	emit := func() {
		p := f.state.LastResultProvenance
		if err := recorder.Emit(metrics.Event{Type: "result_provenance", AgentID: p.AgentID, Reason: p.Classification, Metrics: map[string]any{"provenance": p}}); err != nil {
			t.Fatal(err)
		}
	}
	// Mixed outcomes retain all three failures in the declared 12-event window.
	for i := 0; i < 5; i++ {
		r := f.deliver(i, "agent", i%2 == 0)
		if err := f.apply(r); err != nil {
			t.Fatalf("apply %d: %v (%s %s)", i, err, r.Status, r.Error)
		}
		emit()
		v := f.state.Agents["agent"]
		if i%2 == 0 && f.state.LastResultProvenance.Classification != "authenticated_integrity_failure" {
			t.Fatalf("lost attribution: %+v", f.state.LastResultProvenance)
		}
		count := len(v.SecurityEvidence)
		score := v.SecurityTrust
		if f.apply(r) == nil || len(v.SecurityEvidence) != count || v.SecurityTrust != score {
			t.Fatal("duplicate invented security evidence")
		}
		emit()
		if i < 4 && v.Quarantined {
			t.Fatal("premature mixed-pattern quarantine")
		}
	}
	v := f.state.Agents["agent"]
	if !v.Quarantined || v.SecurityFailures != 3 || len(v.SecurityEvidence) != 5 {
		t.Fatalf("repeat3 gate: quarantined=%t failures=%d evidence=%d", v.Quarantined, v.SecurityFailures, len(v.SecurityEvidence))
	}
	if chosen, _, ok := f.state.SelectAgent(6, time.Now(), time.Minute); ok && chosen == "agent" {
		t.Fatal("quarantined Agent selected")
	}
	if _, ok := f.state.MarkPublishedTo(6, "agent", time.Now()); ok {
		t.Fatal("quarantined Agent assigned directly")
	}
	for i := range f.m.Chunks {
		if f.state.Chunks[i].State == scheduler.StateCompleted {
			continue
		}
		r := f.deliver(i, "rescue", false)
		if err := f.apply(r); err != nil {
			t.Fatalf("recovery: %v %s", err, r.Error)
		}
		emit()
	}
	if !f.state.FinalFileVerified {
		t.Fatal("final verification missing")
	}
	data, err := os.ReadFile(f.output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, f.source) {
		t.Fatal("final bytes mismatch")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{f.secret, auditKey, []byte(base64.RawStdEncoding.EncodeToString(f.keys["agent"])), []byte("capability_token"), []byte("content_proof")} {
		if bytes.Contains(raw, secret) {
			t.Fatal("secret/raw proof leaked")
		}
	}
	previous := ""
	events := 0
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var event metrics.Event
		if json.Unmarshal(line, &event) != nil || event.PreviousHash != previous || metrics.ComputeEventHash(event) != event.EventHash || !metrics.VerifyEventMAC(event, auditKey) {
			t.Fatal("audit chain/MAC failed")
		}
		previous = event.EventHash
		events++
	}
	t.Logf("HTTP sender/worker/strict receiver/scheduler: mixed failures=3, quarantine=true, post-quarantine victim assignments=0, final BLAKE3=%s, verified audit events=%d, config_digest=%s", transfercrypto.BLAKE3Hex(data), events, f.state.Config.Digest())
	if retained != "" {
		row := map[string]any{"run_id": filepath.Base(retained), "scenario": "provenance-real-http-integration", "status": "PASS", "harness_status": "PASS", "system_outcome": "COMPLETED", "expected_outcome": "COMPLETED", "security_classification": "authenticated_integrity_failure", "operational_classification": "not_applicable", "expectation_matched": true, "hash_match": true, "audit_valid": true, "audit_events": events, "final_blake3": transfercrypto.BLAKE3Hex(data), "config_digest": f.state.Config.Digest(), "build_revision": scheduler.ProvenanceBuildRevision, "policy": f.state.Policy, "authenticated_failures": 3, "quarantined": true, "post_quarantine_assignments": 0, "elapsed_ms": time.Since(started).Milliseconds(), "transport": "httptest TCP loopback; no NATS or VM claim"}
		encoded, err := json.MarshalIndent([]any{row}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(retained, "results.json"), encoded, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProvenanceOperationalOnly(t *testing.T) {
	for _, kind := range []string{"timeout", "signed-network-failure"} {
		t.Run(kind, func(t *testing.T) {
			f := newProvenanceFixture(t)
			r := f.deliver(0, "agent", false)
			before := f.state.Agents["agent"].SecurityTrust
			if kind == "timeout" {
				f.state.DueTasks(time.Now().Add(2 * time.Second))
			} else {
				r.Status = protocol.ResultFailed
				r.Receipt = nil
				r.Error = "temporary network failure"
				f.sign(&r)
				if err := f.apply(r); err != nil {
					t.Fatal(err)
				}
			}
			v := f.state.Agents["agent"]
			if v.SecurityTrust != before || v.Quarantined || len(v.SecurityEvidence) != 0 || v.OperationalObservations == 0 {
				t.Fatal("operational evidence crossed security boundary")
			}
		})
	}
}
