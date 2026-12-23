package lifecycleintegration

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/capstone/secure-transfer/internal/batch"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

// This is a small real attack/recovery evidence fixture, separate from the
// 128-chunk performance fixture. It uses existing identities and actual Agent
// CLI fault injection, Receiver receipts and Coordinator Recorder events.
func TestRoundFourLiveReplayRejectionRecovery(t *testing.T) {
	if os.Getenv("TRANSFER_ROUND4_LIVE_REPLAY") != "1" {
		t.Skip("opt-in actual process replay rejection/recovery fixture")
	}
	if os.Getenv("TRANSFER_LIFECYCLE_SMOKE") != "1" {
		t.Fatal("live replay requires the explicitly enabled lifecycle fixture")
	}
	f := newFixture(t, "round4-live-replay")
	identityRoot, payloadRoot := os.Getenv("TRANSFER_ROUND4_IDENTITY_ARCHIVE"), os.Getenv("TRANSFER_ROUND4_PAYLOAD_ARCHIVE")
	if identityRoot == "" || payloadRoot == "" {
		t.Fatal("explicit existing identity and original payload archives required")
	}
	k, secret := roundFourArchive(f, identityRoot)
	for _, record := range k.validity {
		if record["currently_authorized"] != true {
			t.Fatal("existing shared temporary identity is no longer authorized")
		}
	}
	state, source, destination := filepath.Join(f.root, "state"), filepath.Join(f.root, "source"), filepath.Join(f.root, "destination")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	data, err := os.ReadFile(filepath.Join(payloadRoot, "source", "foreground.bin"))
	must(t, err)
	if len(data) < 4*16384 {
		t.Fatal("original payload cannot provide four 16-KiB chunks")
	}
	data = data[:4*16384]
	f.write(filepath.Join(source, "replay-recovery.bin"), data)
	result := map[string]any{"passed": false, "validation_class": "small-real-agent-receiver-coordinator-replay-acceptance", "files": 1, "logical_bytes": len(data), "total_chunks": 4, "chunk_bytes": 16384, "identity_root": identityRoot, "payload_source": "first 64 KiB of original foreground.bin", "fault_mechanism": "existing Agent CLI metadata-tamper-rate=1 plus first on-off payload tamper", "attribution_expectation": "authenticated Receiver rejection; unknown rejection source, no Agent content blame", "persistent_credentials_created": false, "vm_experiment": "deferred"}
	t.Cleanup(func() { f.json("result.json", result) })
	common := []string{"--state", state, "--secret-file", k.secretFile}
	f.wait(f.start("prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "16384"}, k.prepare(), []string{"."})...), 15, true)
	plan, err := batch.Load(state, secret, k.security)
	must(t, err)
	if plan.Version != batch.SecureVersion || len(plan.Entries) != 1 || plan.Entries[0].TotalChunks != 4 || plan.Security.ManifestVersion != 3 || !plan.Security.Encrypted || !plan.Security.RequireProvenanceV2 || !plan.Security.RequireAgentSignatures {
		t.Fatal("live replay secure fixture parameters changed")
	}
	result["batch_id"] = plan.BatchID
	senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
	f.start("sender", f.exe("transfer-batch"), args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap})...)
	f.start("receiver", f.exe("transfer-batch"), args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "fail"})...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	nc, actualResults := captureResults(t, natsURL)
	_, actualAssignments := captureTasks(t, natsURL)
	agentArgs := []string{"-id", k.agentID, "-nats", natsURL, "-workers", "1", "-heartbeat-key-file", k.heartbeatFile, "-agent-key-file", k.agent, "-agent-key-id", k.agentKeyID, "-evidence-provenance-v2", "-instance-lock-dir", filepath.Join(f.root, "agent-instance-locks"), "-seed", "24018566"}
	malicious := f.start("agent-bounded-fault", f.exe("agent"), append(agentArgs, "-metadata-tamper-rate", "1", "-on-off-period", "1000", "-on-off-malicious", "1", "-ground-truth", "on-off-malicious")...)
	runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--tick", "25ms", "--timeout", "2s", "--run-timeout", "12s"})
	first := f.start("owner-fault-phase", f.exe("transfer-batch"), append(runArgs, "--max-attempts", "1")...)
	f.wait(first, 15, false)
	flushTaskCallbacks(t, nc)
	f.json("fault-phase-results.json", actualResults())
	faultResults := actualResults()
	if len(faultResults) != 4 {
		t.Fatalf("expected all four initial bounded fault attempts, observed %d", len(faultResults))
	}
	rejected := actualResults()[0]
	manifest, err := batch.LoadFile(state, plan.Entries[0], secret)
	must(t, err)
	if rejected.Status != protocol.ResultRejected || rejected.Reason != string(protocol.RejectAgentIdentity) || rejected.Receipt == nil {
		t.Fatalf("real Receiver did not reject the bounded payload/metadata fault: status=%s reason=%s", rejected.Status, rejected.Reason)
	}
	verifyActualResult := func(r protocol.ChunkResult) {
		public, err := k.security.AgentKeys.PublicKey(r.AgentID, r.AgentKeyID, r.CompletedAt)
		must(t, err)
		if !transfercrypto.VerifyAgentResultSignature(public, r) {
			t.Fatal("actual Agent result signature invalid")
		}
		if r.Receipt == nil {
			t.Fatal("actual result lacks Receiver receipt")
		}
		must(t, scheduler.VerifyReceiptForResult(r, manifest, secret))
		receiverPublic, err := k.security.ReceiverEvidenceKeys.PublicKey(r.Receipt.DestinationID, r.Receipt.ReceiverKeyID, r.CompletedAt)
		must(t, err)
		if !transfercrypto.VerifyReceiverReceipt(receiverPublic, *r.Receipt) {
			t.Fatal("actual independent Receiver signature invalid")
		}
		if r.Receipt.ContentProof == nil || !transfercrypto.VerifyAgentDeliveryClaimSignature(public, *r.Receipt.ContentProof) {
			t.Fatal("actual submitted content claim signature invalid")
		}
	}
	verifyActualResult(rejected)
	for _, r := range faultResults {
		verifyActualResult(r)
		if r.Status != protocol.ResultRejected || r.Reason != string(protocol.RejectAgentIdentity) || r.Receipt.SourceAuthenticated {
			t.Fatal("all bounded metadata faults must be real authenticated rejections with unknown source")
		}
	}
	checkpointPath := filepath.Join(state, "files", plan.Entries[0].TaskID, "coordinator.checkpoint.json")
	checkpoint, err := scheduler.LoadCheckpointWithMetadata(checkpointPath, manifest.FileID, manifest.SessionID, scheduler.CheckpointMetadata{ManifestDigest: plan.Entries[0].ManifestDigest, AuthKey: secret})
	must(t, err)
	stats := checkpoint.Agents[k.agentID]
	if stats == nil || stats.SecurityFailures != 0 || stats.SecurityTrust != 1 || len(stats.SecurityEvidence) != 0 {
		t.Fatal("unknown-source initial rejections improperly charged Agent security trust")
	}
	result["fault_phase_observed_attempts"] = len(faultResults)
	result["fault_phase_authenticated_rejections"] = len(faultResults)
	result["fault_phase_agent_security_failures"] = stats.SecurityFailures
	result["fault_phase_agent_security_trust"] = stats.SecurityTrust
	malicious.stop()
	f.start("agent-honest-recovery", f.exe("agent"), agentArgs...)
	second := f.start("owner-resumed-recovery", f.exe("transfer-batch"), append(runArgs, "--max-attempts", "3", "--resume")...)
	f.wait(second, 15, true)
	flushTaskCallbacks(t, nc)
	f.json("actual-results.json", actualResults())
	f.json("actual-assignments.json", actualAssignments())
	unique := map[int]bool{}
	retriedSameChunk := false
	for _, r := range actualResults() {
		verifyActualResult(r)
		if r.Status == protocol.ResultCompleted || r.Status == protocol.ResultAccepted {
			unique[r.ChunkIndex] = true
			if r.ChunkIndex == rejected.ChunkIndex && r.Attempt > rejected.Attempt {
				retriedSameChunk = true
			}
		}
	}
	if len(unique) != 4 || !retriedSameChunk {
		t.Fatal("resume did not complete all chunks with a monotonic retry of the rejected chunk")
	}
	f.wait(f.start("verify", f.exe("transfer-batch"), args([]string{"verify"}, common, k.trust(), []string{"--dest-root", destination})...), 10, true)
	receipt, err := batch.Verify(state, destination, secret, k.security)
	must(t, err)
	if receipt.ReceiverAttestation == nil || len(receipt.ReceiverAttestation.Files) != 1 {
		t.Fatal("independent final Receiver attestation missing")
	}
	got, err := os.ReadFile(filepath.Join(destination, "replay-recovery.bin"))
	must(t, err)
	if !bytes.Equal(data, got) {
		t.Fatal("independently verified final bytes differ")
	}
	auditFile, err := os.Open(filepath.Join(state, "events.jsonl"))
	must(t, err)
	analysis, err := metrics.AnalyzeJSONLWithAuditKey(auditFile, nil, secret)
	_ = auditFile.Close()
	must(t, err)
	f.json("authenticated-event-analysis.json", analysis)
	if !analysis.EventChainValidated || !analysis.EventChainValid || analysis.EventChainErrors != 0 || !analysis.AuditMACValidated || !analysis.AuditMACValid || analysis.AuditMACErrors != 0 {
		t.Fatal("actual Coordinator event chain or audit MAC invalid")
	}
	eventsFile, err := os.Open(filepath.Join(state, "events.jsonl"))
	must(t, err)
	defer eventsFile.Close()
	decoder := json.NewDecoder(eventsFile)
	rejections, resumes, retries, verified := 0, 0, 0, 0
	for {
		var event metrics.Event
		if err := decoder.Decode(&event); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if event.Type == "task_published" && event.Attempt > 1 {
			retries++
		}
		if event.Type == "batch_reconciled" && event.Metrics["resume"] == true {
			resumes++
		}
		if event.Type != "batch_result" {
			continue
		}
		if event.Metrics["verified_transition"] == true {
			verified++
		}
		if event.Metrics["receipt_verification_verdict"] != "authenticated_rejected" {
			continue
		}
		rejections++
		if event.Metrics["raw_result_status"] != "rejected" || event.Metrics["raw_result_reason"] != string(protocol.RejectAgentIdentity) || event.Metrics["receipt_reason_code"] != string(protocol.RejectAgentIdentity) || event.Metrics["result_authenticated"] != true {
			t.Fatal("actual rejection audit lost bounded raw reason or verification verdict")
		}
		var provenance scheduler.ResultProvenance
		encoded, err := json.Marshal(event.Metrics["result_provenance"])
		must(t, err)
		must(t, json.Unmarshal(encoded, &provenance))
		if provenance.Classification != "unknown_rejection_source" || provenance.AgentID != "" || provenance.ContentAuthenticated {
			t.Fatal("actual replay rejection incorrectly blames the Agent content source")
		}
	}
	if rejections != len(faultResults) || resumes < 1 || retries < 4 || verified != 4 {
		t.Fatalf("actual audit coverage rejection=%d resume=%d retry=%d verified=%d", rejections, resumes, retries, verified)
	}
	result["passed"] = true
	result["actual_authenticated_rejections"] = rejections
	result["actual_resume_observations"] = resumes
	result["actual_retry_publications"] = retries
	result["actual_verified_transitions"] = verified
	result["expected_replay_reason"] = string(protocol.RejectAgentIdentity)
	result["expected_replay_source_classification"] = "unknown_rejection_source"
	result["actual_agent_receiver_signatures_and_receipt_mac_verified"] = true
	result["event_chain_and_audit_mac_verified"] = true
	result["final_receiver_attestation_and_exact_bytes_verified"] = true
	result["replay_state"] = state
	result["browser_acceptance"] = "separate existing authenticated Replay browser fixture must consume this actual state"
	f.json("browser-fixture.json", map[string]any{"artifact": state, "secret_file": k.secretFile, "token_file": k.tokenFile, "coordinator_keys": k.coordinatorRing, "agent_keys": k.agentRing, "receiver_keys": k.receiverRing, "expected_authenticated_rejections": rejections, "expected_retry_publications": retries, "expected_resume_observations": resumes, "expected_verified_transitions": 4, "expected_reason": string(protocol.RejectAgentIdentity), "expected_source_classification": "unknown_rejection_source", "expected_agent_id": ""})
	t.Logf("actual authenticated Replay state ready: %s (rejection=%d retry=%d resume=%d verified=%d)", state, rejections, retries, resumes, verified)
}
