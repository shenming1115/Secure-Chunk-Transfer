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
	"strings"
	"sync"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/evidence"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

var boundPaths = []string{"v2", "v3-full", "v3-root", "v4-full", "v4-root"}

type boundFixture struct {
	*provenanceFixture
	receiverKey   ed25519.PrivateKey
	receiverStore *receiver.Store
}

func newBoundFixture(t *testing.T, path string) *boundFixture {
	t.Helper()
	f := &boundFixture{provenanceFixture: &provenanceFixture{t: t, secret: []byte("bound-test-auth-not-production"), keys: map[string]ed25519.PrivateKey{}, source: bytes.Repeat([]byte("abcdefgh"), 32)}}
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	f.output = filepath.Join(dir, "out")
	if err := os.WriteFile(source, f.source, 0600); err != nil {
		t.Fatal(err)
	}
	key, err := transfercrypto.GenerateDataKey()
	if err != nil {
		t.Fatal(err)
	}
	mode := manifest.VerificationFullList
	if strings.HasSuffix(path, "root") {
		mode = manifest.VerificationMerkleRoot
	}
	switch {
	case path == "v2":
		f.m, err = manifest.GenerateFromFile(context.Background(), source, 8, "bound-session", f.secret)
	case strings.HasPrefix(path, "v3"):
		f.m, err = manifest.GenerateV3(context.Background(), source, 8, "bound-session", "1", "key", f.secret, manifest.GenerateOptions{VerificationMode: mode, DataKey: key})
	default:
		f.m, err = manifest.GenerateErasureV4(context.Background(), source, 8, "bound-session", "1", "key", f.secret, key, mode, erasure.Profile{DataShards: 2, ParityShards: 1})
	}
	if err != nil {
		t.Fatal(err)
	}
	records := []identity.PublicKeyRecord{}
	for _, id := range []string{"agent", "rescue", "receiver-cp2"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[id] = priv
		records = append(records, identity.PublicKeyRecord{AgentID: id, KeyID: id + "-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour), Status: identity.KeyActive})
	}
	ring, err := identity.New(identity.File{Version: 1, Generation: 1, Keys: records[:2]})
	if err != nil {
		t.Fatal(err)
	}
	receiverRing, err := identity.New(identity.File{Version: 1, Generation: 1, Keys: records[2:]})
	if err != nil {
		t.Fatal(err)
	}
	f.receiverKey = f.keys["receiver-cp2"]
	var ss *sender.Server
	if path == "v2" {
		ss, err = sender.NewServer(source)
	} else {
		ss, err = sender.NewSecureServer(source, f.m, key)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	sh := httptest.NewServer(ss.Handler())
	t.Cleanup(sh.Close)
	f.senderURL = sh.URL
	rs, err := receiver.NewStoreWithOptions(f.output, f.secret, receiver.StoreOptions{DataKey: key, AgentPublicKeyring: ring, RequireAgentSignatures: true, RequireProvenanceV2: true, ReceiverID: "receiver-cp2", EvidenceKeyID: "receiver-cp2-key", EvidenceSigningKey: f.receiverKey}, f.m)
	if err != nil {
		t.Fatal(err)
	}
	f.receiverStore = rs
	t.Cleanup(func() { _ = rs.Close() })
	rh := httptest.NewServer(rs.Handler())
	t.Cleanup(rh.Close)
	f.receiverURL = rh.URL
	cfg := scheduler.DefaultConfig()
	cfg.PolicyVersion = "dual-trust-v5-provenance2"
	cfg.RequireProvenance = true
	cfg.EvidenceDestination = "receiver-cp2"
	cfg.EnableAuthenticatedRepeatGate = true
	f.state = scheduler.NewStateWithConfig(f.m.TotalChunks, 8, time.Second, cfg)
	f.state.EvidenceKeyring = ring
	f.state.ReceiverEvidenceKeyring = receiverRing
	if err := f.state.SetPolicy(scheduler.PolicyDualTrustProvenanceV2); err != nil {
		t.Fatal(err)
	}
	if err := f.state.ValidateEvidencePath(f.m, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"agent", "rescue"} {
		f.state.RegisterAgent(id, "ready", time.Now())
	}
	return f
}

func (f *boundFixture) task(index int, id string) protocol.ChunkTask {
	attempt, ok := f.state.MarkPublishedTo(index, id, time.Now())
	if !ok {
		f.t.Fatal("assignment refused")
	}
	task := protocol.ChunkTask{EvidenceProtocol: 2, EvidenceDestination: "receiver-cp2", FileID: f.m.FileID, FileVersion: f.m.FileVersion, SessionID: f.m.SessionID, ManifestID: f.m.ManifestID, ManifestDigest: manifest.IdentityDigest(f.m), Attempt: attempt, SenderURL: f.senderURL, ReceiverURL: f.receiverURL, AgentHint: id, Chunk: f.m.Chunks[index]}
	task.AssignmentSignature = transfercrypto.SignAssignment(f.secret, transfercrypto.AssignmentAuthFields{FileID: task.FileID, FileVersion: task.FileVersion, SessionID: task.SessionID, ChunkIndex: index, Attempt: attempt, AssignedAgent: id})
	return task
}
func (f *boundFixture) worker(id string, corrupt bool) *Worker {
	cfg := FaultConfig{}
	if corrupt {
		cfg.TamperRate = 1
	}
	w := NewWorkerWithFaults(id, f.client, NewFaultInjector(cfg, 24018566))
	w.SetAgentIdentity(id+"-key", f.keys[id])
	w.EvidenceProvenanceV2 = true
	return w
}
func (f *boundFixture) deliver(index int, id string, corrupt bool) protocol.ChunkResult {
	return f.worker(id, corrupt).ProcessTask(context.Background(), f.task(index, id))
}
func cloneBound(r protocol.ChunkResult) protocol.ChunkResult {
	b, _ := json.Marshal(r)
	var out protocol.ChunkResult
	_ = json.Unmarshal(b, &out)
	return out
}
func (f *boundFixture) resignReceipt(r *protocol.ChunkResult) {
	x := r.Receipt
	x.Signature = transfercrypto.SignReceipt(f.secret, transfercrypto.ReceiptAuthFields{Version: x.ProtocolVersion, DestinationID: x.DestinationID, ReceiverKeyID: x.ReceiverKeyID, FileID: x.FileID, FileVersion: x.FileVersion, SessionID: x.SessionID, Index: x.ChunkIndex, Attempt: x.Attempt, AgentID: x.AgentID, Status: x.Status, Reason: x.Reason, Nonce: x.Nonce, Hash: x.BLAKE3Hash, FinalFileHash: x.FinalFileHash, FinalFileVerified: x.FinalFileVerified, ReconstructedGroup: x.ReconstructedGroup, SatisfiedChunks: x.SatisfiedChunks, ContentProof: x.ContentProof, ObservedPayloadHash: x.ObservedPayloadHash, SourceAuthenticated: x.SourceAuthenticated})
	x.ReceiverSignature = transfercrypto.SignReceiverReceipt(f.receiverKey, *x)
	f.sign(r)
}

func TestBoundRealPaths(t *testing.T) {
	for _, path := range boundPaths {
		t.Run(path, func(t *testing.T) {
			f := newBoundFixture(t, path)
			r := f.deliver(0, "agent", true)
			if r.Status != protocol.ResultRejected || r.Receipt == nil || r.Receipt.ProtocolVersion != 4 {
				t.Fatalf("expected signed rejection: %s %s", r.Status, r.Error)
			}
			mutations := []struct {
				name        string
				mutate      func(*protocol.ChunkResult)
				receiptSign bool
			}{
				{"unsigned-victim", func(r *protocol.ChunkResult) { r.AgentSignature = "" }, false},
				{"wrong-session", func(r *protocol.ChunkResult) { r.SessionID = "wrong"; f.sign(r) }, false},
				{"wrong-manifest", func(r *protocol.ChunkResult) { r.ManifestDigest = "wrong"; f.sign(r) }, false},
				{"wrong-attempt", func(r *protocol.ChunkResult) { r.Attempt++; f.sign(r) }, false},
				{"wrong-chunk", func(r *protocol.ChunkResult) { r.ChunkIndex++; f.sign(r) }, false},
				{"wrong-destination", func(r *protocol.ChunkResult) { r.Receipt.DestinationID = "elsewhere" }, true},
				{"wrong-proof-destination", func(r *protocol.ChunkResult) { r.Receipt.ContentProof.DestinationID = "elsewhere" }, true},
				{"wrong-group", func(r *protocol.ChunkResult) { r.Receipt.ContentProof.GroupID++ }, true},
				{"wrong-shard", func(r *protocol.ChunkResult) { r.Receipt.ContentProof.ShardIndex++ }, true},
				{"bad-receiver-signature", func(r *protocol.ChunkResult) { r.Receipt.ReceiverSignature = "bad"; f.sign(r) }, false},
				{"missing-receiver-signature", func(r *protocol.ChunkResult) { r.Receipt.ReceiverSignature = ""; f.sign(r) }, false},
				{"receipt-downgrade", func(r *protocol.ChunkResult) { r.Receipt.ProtocolVersion = 3 }, true},
			}
			for _, tc := range mutations {
				t.Run(tc.name, func(t *testing.T) {
					copy := cloneBound(r)
					tc.mutate(&copy)
					if tc.receiptSign {
						copy.Receipt.ContentProof.Signature = transfercrypto.SignAgentDeliveryClaim(f.keys["agent"], *copy.Receipt.ContentProof)
						f.resignReceipt(&copy)
					}
					// Isolate each input against the same active assignment, without mutating
					// the Receiver or hiding a previous scheduler effect.
					saved, _ := json.Marshal(f.state)
					defer func() {
						var s scheduler.State
						_ = json.Unmarshal(saved, &s)
						s.EvidenceKeyring = f.state.EvidenceKeyring
						s.ReceiverEvidenceKeyring = f.state.ReceiverEvidenceKeyring
						f.state = &s
					}()
					_ = f.apply(copy)
					v := f.state.Agents["agent"]
					if v.SecurityTrust != 1 || v.SecurityFailures != 0 || v.Quarantined {
						t.Fatal("ambiguous event penalized victim")
					}
				})
			}
			if err := f.apply(r); err != nil {
				t.Fatal(err)
			}
			if f.state.Agents["agent"].SecurityFailures != 1 || f.state.LastResultProvenance.Classification != "authenticated_integrity_failure" {
				t.Fatalf("missing corruption attribution: %+v", f.state.LastResultProvenance)
			}
			s := f.state.Agents["agent"].SecurityTrust
			if f.apply(r) == nil || f.state.Agents["agent"].SecurityFailures != 1 || f.state.Agents["agent"].SecurityTrust != s {
				t.Fatal("replay produced evidence")
			}
			// Attempt 2 is another identity. A late result from attempt 1 cannot frame it.
			good := f.deliver(0, "rescue", false)
			if f.apply(r) == nil || f.state.Agents["rescue"].SecurityTrust != 1 {
				t.Fatal("old attempt blamed new Agent")
			}
			if err := f.apply(good); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type boundTransit struct{ download bool }

func (x boundTransit) RoundTrip(req *http.Request) (*http.Response, error) {
	if !x.download && req.Method == http.MethodPost {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		marker := []byte("filename=\"chunk.bin\"")
		pos := bytes.Index(raw, marker)
		if pos >= 0 {
			offset := bytes.Index(raw[pos:], []byte("\r\n\r\n"))
			if offset >= 0 {
				raw[pos+offset+4] ^= 1
			}
		}
		req.Body = io.NopCloser(bytes.NewReader(raw))
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err == nil && x.download && req.Method == http.MethodGet {
		raw, e := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if e != nil {
			return nil, e
		}
		if len(raw) > 0 {
			raw[0] ^= 1
		}
		resp.Body = io.NopCloser(bytes.NewReader(raw))
	}
	return resp, err
}

func TestBoundTransitAndOperational(t *testing.T) {
	for _, path := range boundPaths {
		for _, download := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s-download=%t", path, download), func(t *testing.T) {
				f := newBoundFixture(t, path)
				f.client = &http.Client{Transport: boundTransit{download: download}, Timeout: 10 * time.Second}
				r := f.deliver(0, "agent", false)
				if err := f.apply(r); err != nil {
					t.Fatal(err)
				}
				v := f.state.Agents["agent"]
				if v.SecurityTrust != 1 || v.SecurityFailures != 0 || v.Quarantined {
					t.Fatal("transit corruption attributed to honest Agent")
				}
				if download && r.Status != protocol.ResultFailed {
					t.Fatal("download corruption not operational")
				}
				if !download && (r.Status != protocol.ResultRejected || f.state.LastResultProvenance.ContentAuthenticated) {
					t.Fatal("transit corruption source authenticated")
				}
			})
		}
	}
	for _, path := range boundPaths {
		t.Run(path+"-shared-timeout", func(t *testing.T) {
			f := newBoundFixture(t, path)
			f.task(0, "agent")
			f.task(1, "rescue")
			f.state.DueTasks(time.Now().Add(2 * time.Second))
			for _, id := range []string{"agent", "rescue"} {
				v := f.state.Agents[id]
				if v.SecurityTrust != 1 || v.Quarantined || v.OperationalObservations == 0 {
					t.Fatal("timeout changed S")
				}
			}
			if !f.state.SharedNetworkDegraded {
				t.Fatal("shared failure not identified")
			}
		})
	}
}

func TestBoundKeyLifecycleAndConcurrentReplay(t *testing.T) {
	for _, path := range boundPaths {
		t.Run(path, func(t *testing.T) {
			f := newBoundFixture(t, path)
			r := f.deliver(0, "agent", true)
			records := f.state.EvidenceKeyring.Records()
			for i := range records {
				if records[i].AgentID == "agent" {
					records[i].Status = identity.KeyRevoked
					records[i].RevokedAt = time.Now().Add(-time.Second)
				}
			}
			next, err := identity.New(identity.File{Version: 1, Generation: 2, Keys: records})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.state.EvidenceKeyring.Replace(next); err != nil {
				t.Fatal(err)
			}
			if f.apply(r) == nil || f.state.Agents["agent"].SecurityTrust != 1 {
				t.Fatal("revoked evidence accepted")
			}
			// Receiver uploads and keyring reads share state; scheduler, as in the
			// coordinator, remains single-writer while these deliveries run concurrently.
			task := f.task(1, "rescue")
			var wg sync.WaitGroup
			results := make(chan protocol.ChunkResult, 8)
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); results <- f.worker("rescue", false).ProcessTask(context.Background(), task) }()
			}
			wg.Wait()
			close(results)
			for result := range results {
				_ = f.apply(result)
			}
			if f.state.Agents["rescue"].SecurityFailures != 0 || f.state.Agents["rescue"].Quarantined {
				t.Fatal("duplicate concurrent deliveries invented malicious evidence")
			}
		})
	}
}

func TestBoundSmoke(t *testing.T) {
	for _, path := range boundPaths {
		t.Run(path, func(t *testing.T) {
			started := time.Now()
			f := newBoundFixture(t, path)
			dir := t.TempDir()
			if root := os.Getenv("CP2_BOUND_EVIDENCE_ROOT"); root != "" {
				dir = filepath.Join(root, "bound-smoke-"+path)
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			auditKey := []byte("bound-smoke-audit-test-only")
			rec, err := metrics.NewRecorderWithKey(filepath.Join(dir, "events.jsonl"), auditKey)
			if err != nil {
				t.Fatal(err)
			}
			defer rec.Close()
			raw, err := os.OpenFile(filepath.Join(dir, "raw-results.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			encoder := json.NewEncoder(raw)
			if err = rec.Emit(metrics.Event{Type: "evidence_policy", Metrics: f.state.EvidenceMetadata()}); err != nil {
				t.Fatal(err)
			}
			apply := func(r protocol.ChunkResult) error {
				t.Helper()
				if err := encoder.Encode(r); err != nil {
					t.Fatal(err)
				}
				err := f.apply(r)
				p := f.state.LastResultProvenance
				if e := rec.Emit(metrics.Event{Type: "result_provenance", AgentID: p.AgentID, ChunkIndex: r.ChunkIndex, Attempt: r.Attempt, Reason: p.Classification, Metrics: map[string]any{"provenance": p, "policy": f.state.Policy}}); e != nil {
					t.Fatal(e)
				}
				return err
			}
			for i := 0; i < 5; i++ {
				r := f.deliver(i, "agent", i%2 == 0)
				if err := apply(r); err != nil {
					t.Fatal(err)
				}
			}
			if !f.state.Agents["agent"].Quarantined || f.state.Agents["agent"].SecurityFailures != 3 {
				t.Fatal("authenticated failures not quarantined")
			}
			if _, ok := f.state.MarkPublishedTo(6, "agent", time.Now()); ok {
				t.Fatal("assignment after quarantine")
			}
			good := f.deliver(5, "rescue", false)
			forged := cloneBound(good)
			forged.AgentSignature = "forged"
			if apply(forged) == nil || f.state.Agents["rescue"].SecurityTrust != 1 {
				t.Fatal("victim impersonation accepted")
			}
			if err := apply(good); err != nil {
				t.Fatal(err)
			}
			for i := range f.m.Chunks {
				if f.state.Chunks[i].State == scheduler.StateCompleted {
					continue
				}
				if err := apply(f.deliver(i, "rescue", false)); err != nil {
					t.Fatal(err)
				}
			}
			got, err := os.ReadFile(f.output)
			if err != nil || !bytes.Equal(got, f.source) || !f.state.FinalFileVerified {
				t.Fatal("final digest/completion mismatch")
			}
			eventBytes, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			prev := ""
			count := 0
			for _, line := range bytes.Split(bytes.TrimSpace(eventBytes), []byte("\n")) {
				var e metrics.Event
				if json.Unmarshal(line, &e) != nil || e.PreviousHash != prev || metrics.ComputeEventHash(e) != e.EventHash || !metrics.VerifyEventMAC(e, auditKey) {
					t.Fatal("audit invalid")
				}
				prev = e.EventHash
				count++
			}
			for _, secret := range [][]byte{f.secret, auditKey, f.source, []byte(base64.RawStdEncoding.EncodeToString(f.receiverKey))} {
				if bytes.Contains(eventBytes, secret) {
					t.Fatal("sensitive audit content")
				}
			}
			result := map[string]any{"run_id": "bound-smoke-" + path, "scenario": path + "-corruption-and-forged-victim", "status": "PASS", "harness_status": "PASS", "system_outcome": "COMPLETED", "expected_outcome": "COMPLETED", "security_classification": "authenticated_integrity_failure", "operational_classification": "not_applicable", "expectation_matched": true, "hash_match": true, "audit_valid": true, "metadata": f.state.EvidenceMetadata(), "manifest_version": f.m.FormatVersion, "verification_mode": f.m.VerificationMode, "final_blake3": transfercrypto.BLAKE3Hex(got), "audit_events": count, "authenticated_failures": 3, "forged_victim_rejected": true, "victim_security_trust": f.state.Agents["rescue"].SecurityTrust, "post_quarantine_assignments": 0, "elapsed_ms": time.Since(started).Milliseconds(), "scope": "real HTTP components, single process, not NATS/VM or formal performance evidence"}
			output, _ := json.MarshalIndent([]any{result}, "", "  ")
			if err = os.WriteFile(filepath.Join(dir, "results.json"), output, 0600); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s PASS receipt=4 claim=3 quarantine=true impersonation=rejected final=%s audit_events=%d build=%s", path, transfercrypto.BLAKE3Hex(got), count, evidence.BuildRevision)
		})
	}
}

func TestBoundOracleAndMonitorCannotChangeSelection(t *testing.T) {
	f := newBoundFixture(t, "v4-root")
	b, err := json.Marshal(f.state)
	if err != nil {
		t.Fatal(err)
	}
	var other scheduler.State
	if err = json.Unmarshal(b, &other); err != nil {
		t.Fatal(err)
	}
	other.Agents["agent"].GroundTruth = "malicious"
	other.Agents["rescue"].GroundTruth = "honest"
	for i := 0; i < 10; i++ {
		_ = transferctl.Render(transferctl.Snapshot{Overview: transferctl.Overview{Policy: string(other.Policy), EvidenceMode: "provenance-enforced", ReceiptProtocol: 4, ContentClaimProtocol: 3}}, transferctl.UIState{}, 120, 40, true)
	}
	now := time.Now()
	a, ar, aok := f.state.SelectAgent(0, now, time.Minute)
	bID, br, bok := other.SelectAgent(0, now, time.Minute)
	if a != bID || ar != br || aok != bok {
		t.Fatal("oracle/monitor changed scheduling")
	}
}

func TestBoundRotationReceiverRevocationAndValidation(t *testing.T) {
	for _, path := range boundPaths {
		t.Run(path, func(t *testing.T) {
			f := newBoundFixture(t, path)
			if f.state.ValidateEvidencePath(f.m, false) == nil {
				t.Fatal("non-strict provenance accepted")
			}
			unsupported := *f.m
			unsupported.FormatVersion = 5
			if f.state.ValidateEvidencePath(&unsupported, true) == nil {
				t.Fatal("future protocol accepted")
			}
			saved := f.state.ReceiverEvidenceKeyring
			f.state.ReceiverEvidenceKeyring = nil
			if f.state.ValidateEvidencePath(f.m, true) == nil {
				t.Fatal("missing Receiver keyring accepted")
			}
			f.state.ReceiverEvidenceKeyring = saved
			if err := f.state.SetPolicy(scheduler.PolicyDualTrustRepeat3); err == nil {
				t.Fatal("contradictory legacy selection accepted")
			}
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			records := f.state.EvidenceKeyring.Records()
			for i := range records {
				if records[i].AgentID == "agent" {
					records[i].Status = identity.KeyRotated
				}
			}
			records = append(records, identity.PublicKeyRecord{AgentID: "agent", KeyID: "next-agent-key", PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Status: identity.KeyActive})
			next, err := identity.New(identity.File{Version: 1, Generation: 2, Keys: records})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.state.EvidenceKeyring.Replace(next); err != nil {
				t.Fatal(err)
			}
			w := f.worker("agent", true)
			w.SetAgentIdentity("next-agent-key", key)
			r := w.ProcessTask(context.Background(), f.task(0, "agent"))
			if err := f.apply(r); err != nil || f.state.Agents["agent"].SecurityFailures != 1 {
				t.Fatalf("rotated current key rejected: %v", err)
			}
			r = f.deliver(1, "rescue", true)
			receiverRecords := f.state.ReceiverEvidenceKeyring.Records()
			receiverRecords[0].Status = identity.KeyRevoked
			receiverRecords[0].RevokedAt = time.Now().Add(-time.Second)
			next, err = identity.New(identity.File{Version: 1, Generation: 2, Keys: receiverRecords})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.state.ReceiverEvidenceKeyring.Replace(next); err != nil {
				t.Fatal(err)
			}
			if f.apply(r) == nil || f.state.Agents["rescue"].SecurityFailures != 0 {
				t.Fatal("revoked Receiver created Agent evidence")
			}
		})
	}
}

func TestBoundNoBlameForVerifiedRepresentationWithSystemFailure(t *testing.T) {
	for _, path := range []string{"v3-root", "v4-root"} {
		for _, reason := range []protocol.RejectionReason{protocol.RejectAEADFailure, protocol.RejectMerkleProof, protocol.RejectErasureReconstruction, protocol.RejectFinalHashMismatch, protocol.RejectWriteFailed} {
			t.Run(path+"-"+string(reason), func(t *testing.T) {
				f := newBoundFixture(t, path)
				r := f.deliver(0, "agent", false)
				r.Status = protocol.ResultRejected
				r.Receipt.Status = string(protocol.ResultRejected)
				r.Receipt.Reason = string(reason)
				f.resignReceipt(&r)
				before := *f.state.Agents["agent"]
				if err := f.apply(r); err != nil {
					t.Fatal(err)
				}
				classification := "unknown_rejection_source"
				if reason == protocol.RejectWriteFailed {
					classification = "receiver_storage_failure"
				}
				if f.state.Agents["agent"].SecurityFailures != 0 || f.state.Agents["agent"].SecurityTrust != 1 || f.state.LastResultProvenance.Classification != classification {
					t.Fatal("system failure on correct ciphertext attributed as malicious bytes")
				}
				if reason == protocol.RejectWriteFailed {
					stats := f.state.Agents["agent"]
					if stats.OperationalReliability != before.OperationalReliability || stats.OperationalObservations != before.OperationalObservations || stats.TransportFailures != before.TransportFailures || stats.ForecastObservations != before.ForecastObservations || stats.EWMALatencyMS != before.EWMALatencyMS || stats.EWMAThroughput != before.EWMAThroughput || stats.ReliabilityPenalty != before.ReliabilityPenalty || stats.Rejected != before.Rejected {
						t.Fatal("Receiver storage failure changed Agent operational reliability or performance")
					}
				}
			})
		}
	}
}
