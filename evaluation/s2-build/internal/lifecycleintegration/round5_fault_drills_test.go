package lifecycleintegration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

// Identities use the existing integration helpers. This explicit gate is only
// set by the isolated runner; these are temporary local fixtures, not accounts,
// certificates, broker users, or deployment credentials.
func TestRoundFiveCreateIsolatedIdentityFixture(t *testing.T) {
	if os.Getenv("TRANSFER_ROUND5_CREATE_ISOLATED_FIXTURE") != "1" {
		t.Skip("temporary isolated identity creation requires its explicit authorization gate")
	}
	f := newFixture(t, "round5-shared-identity")
	f.roundTwoKeys()
	f.secret()
	f.write(filepath.Join(f.private, "agent-heartbeat.key"), []byte(base64.RawStdEncoding.EncodeToString(randomBytes(t, 32))))
	if archive := os.Getenv("TRANSFER_ROUND5_PAYLOAD_ARCHIVE"); archive != "" {
		for _, name := range []string{"transfer.key", "agent-heartbeat.key", "sender-wrap.key"} {
			data, err := os.ReadFile(filepath.Join(archive, "private", name))
			must(t, err)
			f.write(filepath.Join(f.private, name), data)
		}
	}
	tokenFile := os.Getenv("TRANSFER_ROUND4_CONTROL_TOKEN_FILE")
	if tokenFile == "" {
		tokenFile = filepath.Join(f.private, "console-control.key")
		_, err := batch.LoadControlToken(tokenFile, true) // normal private-file ACL creation
		must(t, err)
	}
	k, _ := roundFourArchive(f, f.root)
	for _, v := range k.validity {
		if v["currently_authorized"] != true {
			t.Fatal("temporary identity is not currently authorized")
		}
	}
	// Path-only metadata is safe to publish. Credential values stay private.
	f.json("shared-fixture.json", map[string]any{"status": "passed", "identity_root": f.root, "control_token_file": tokenFile, "identity_ttl": "one hour from existing helper activation timestamp", "scope": "temporary isolated loopback integration fixture", "public_keys": []string{k.coordinatorRing, k.receiverRing, k.agentRing, k.xpublic}, "persistent_credentials_created": false})
}

// Read-only acceptance for a retained success or failure archive. In particular,
// a deadline failure is an authenticated prefix, never a fabricated terminal
// failure/completion event. This creates no processes, identities or events.
func TestRoundFiveReplaySavedFaultState(t *testing.T) {
	state := os.Getenv("TRANSFER_ROUND5_SAVED_STATE")
	if state == "" {
		t.Skip("explicit retained fault state required for read-only Replay acceptance")
	}
	f := newFixture(t, "round5-saved-state-replay")
	result := map[string]any{"status": "failed", "state_root": state, "scope": "read-only retained actual Coordinator evidence; no new transfer events or identities"}
	t.Cleanup(func() { f.json("result.json", result) })
	k, secret := roundFourArchive(f, os.Getenv("TRANSFER_ROUND5_IDENTITY_ROOT"))
	pages, err := roundFiveSavedReplay(state, secret, k.security)
	must(t, err)
	if expected := os.Getenv("TRANSFER_ROUND5_EXPECT_COMPLETENESS"); expected != "" && pages[0].Run.Completeness != expected {
		t.Fatalf("actual retained-state completeness %s differs from requested %s", pages[0].Run.Completeness, expected)
	}
	f.json("saved-state-replay.json", pages)
	result["status"], result["digest"], result["facts"], result["completeness"] = "passed", pages[0].Run.Digest, pages[len(pages)-1].Facts, pages[0].Run.Completeness
}

// Each invocation gets a new payload, plan, loopback broker, state and owned
// child processes. The runner invokes every requested case, including after a
// failure, and retains each result. No network or disk-filling host fault is used.
func TestRoundFiveIsolatedFaultDrill(t *testing.T) {
	if os.Getenv("TRANSFER_ROUND5_FAULT_DRILL") != "1" {
		t.Skip("opt-in isolated actual-process fault drill")
	}
	scenario := os.Getenv("TRANSFER_ROUND5_SCENARIO")
	if scenario != "delay" && scenario != "dropped-chunk" && scenario != "tamper" && scenario != "process-restart" {
		t.Fatalf("unknown bounded scenario %q", scenario)
	}
	f := newFixture(t, "round5-"+scenario)
	result := map[string]any{"status": "failed", "scenario": scenario, "reason": "fixture incomplete; inspect retained test log", "validation_class": "small-real-agent-receiver-coordinator-isolated-fault-drill", "artifact_root": f.root, "persistent_credentials_created": false, "scope": "temporary payload and owned processes on random loopback ports", "bytes_scope": "logical/plaintext and encoded bytes of republished assignments, separately labelled; no claim of observed network-interface traffic"}
	var failedStateReplay func()
	t.Cleanup(func() {
		// Registered before child-process cleanup, hence executed after all
		// owned processes stop. Failed saved state is evidence too.
		if t.Failed() {
			result["status"], result["reason"] = "failed", "fixture or cleanup assertion failed; inspect retained test log"
			if failedStateReplay != nil {
				failedStateReplay()
			}
		}
		f.json("result.json", result)
	})
	if os.Getenv("TRANSFER_ROUND5_CREATE_ISOLATED_FIXTURE") != "1" {
		t.Fatal("explicit isolated identity authorization gate is required")
	}
	identityRoot := os.Getenv("TRANSFER_ROUND5_IDENTITY_ROOT")
	if identityRoot == "" {
		t.Fatal("explicit shared temporary identity root is required")
	}
	k, secret := roundFourArchive(f, identityRoot)
	for _, record := range k.validity {
		if record["currently_authorized"] != true {
			t.Fatal("shared temporary identity expired or is not currently authorized")
		}
	}
	// Tamper/drop recovery has a different authenticated identity. Drop needs
	// an alternate worker because the original worker honors AvoidAgents.
	honestID, honestKeyID, honestKey := k.agentID, k.agentKeyID, k.agent
	if scenario == "tamper" || scenario == "dropped-chunk" {
		honestID, honestKeyID = "round5-honest-rescue", "round5-honest-rescue-key"
		var rescueRing string
		honestKey, rescueRing, _, _ = f.identityKeys("rescue-agent", honestID, honestKeyID)
		var original, rescue identity.File
		readIdentity := func(path string, dst *identity.File) {
			data, err := os.ReadFile(path)
			must(t, err)
			must(t, json.Unmarshal(data, dst))
		}
		readIdentity(k.agentRing, &original)
		readIdentity(rescueRing, &rescue)
		original.Keys = append(original.Keys, rescue.Keys...)
		k.agentRing = filepath.Join(f.root, "drill-agent-public.json")
		data, err := json.Marshal(original)
		must(t, err)
		f.write(k.agentRing, data)
		k.security.AgentKeys, err = identity.Load(k.agentRing)
		must(t, err)
	}
	source, destination, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	chunks := 8
	if scenario == "process-restart" {
		chunks = 16
	}
	// Deterministic local data gives an exact content oracle without copying or
	// changing any archived evidence. Each payload is only 128 or 256 KiB.
	data := make([]byte, chunks*16384)
	for i := range data {
		data[i] = byte((i*29 + i/16384 + 17) % 251)
	}
	f.write(filepath.Join(source, "fault-drill.bin"), data)
	common := []string{"--state", state, "--secret-file", k.secretFile}
	f.wait(f.start("prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "16384"}, k.prepare(), []string{"."})...), 15, true)
	plan, err := batch.Load(state, secret, k.security)
	must(t, err)
	if len(plan.Entries) != 1 || plan.Entries[0].TotalChunks != chunks || plan.Security == nil || !plan.Security.RequireProvenanceV2 || !plan.Security.Encrypted || plan.Security.ManifestVersion != 3 {
		t.Fatal("isolated drill workload or authenticated encryption mode changed")
	}
	entry := plan.Entries[0]
	m, err := batch.LoadFile(state, entry, secret)
	must(t, err)
	f.json("replay-fixture.json", map[string]any{"artifact": state, "state_root": state, "secret_file": k.secretFile, "control_token_file": k.tokenFile, "coordinator_keyring": k.coordinatorRing, "agent_keyring": k.agentRing, "receiver_evidence_keyring": k.receiverRing, "token_file": k.tokenFile, "coordinator_keys": k.coordinatorRing, "agent_keys": k.agentRing, "receiver_keys": k.receiverRing})
	failedStateReplay = func() {
		pages, replayErr := roundFiveSavedReplay(state, secret, k.security)
		if replayErr != nil {
			result["failed_state_replay"] = map[string]any{"status": "unavailable", "reason": replayErr.Error()}
			return
		}
		f.json("failed-state-replay.json", pages)
		result["failed_state_replay"] = map[string]any{"status": "authenticated", "facts": pages[len(pages)-1].Facts, "completeness": pages[0].Run.Completeness, "digest": pages[0].Run.Digest}
	}
	result["batch_id"], result["total_chunks"], result["logical_bytes"] = plan.BatchID, chunks, len(data)
	result["replay_state"] = state
	senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
	senderArgs := args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap})
	receiverArgs := args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "fail"})
	sender := f.start("sender-before", f.exe("transfer-batch"), senderArgs...)
	receiver := f.start("receiver-before", f.exe("transfer-batch"), receiverArgs...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	nc, assignments := captureTasks(t, natsURL)
	resultNC, results := captureResults(t, natsURL)
	t.Cleanup(func() {
		// Preserve observations even when a later assertion or process fails.
		f.write(filepath.Join(f.private, "actual-results.json"), roundFiveJSON(t, results()))
		f.json("actual-assignments.json", assignments())
	})
	agentArgs := func(id, keyID, key string) []string {
		return []string{"-id", id, "-nats", natsURL, "-workers", "1", "-heartbeat-key-file", k.heartbeatFile, "-agent-key-file", key, "-agent-key-id", keyID, "-evidence-provenance-v2", "-instance-lock-dir", filepath.Join(f.root, "agent-instance-locks"), "-seed", "24018566"}
	}
	faultArgs := agentArgs(k.agentID, k.agentKeyID, k.agent)
	switch scenario {
	case "delay":
		faultArgs = append(faultArgs, "-slow", "150ms", "-ground-truth", "slow-honest")
		result["fault_mechanism"] = "existing Agent -slow 150ms for every task; 1s lease"
	case "dropped-chunk":
		faultArgs = append(faultArgs, "-drop-first", "1", "-ground-truth", "intermittently-unavailable")
		result["fault_mechanism"] = "existing Agent drops first task without upload/result; distinct honest alternate worker starts after observed lease timeout"
		result["recovery_requires"] = "second authorized honest Agent; not a claim of automatic single-Agent recovery"
	case "tamper":
		faultArgs = append(faultArgs, "-on-off-period", "1000", "-on-off-malicious", "1", "-ground-truth", "on-off-malicious")
		result["fault_mechanism"] = "existing Agent tampers first actual upload bytes and signs submitted bad representation"
	case "process-restart":
		faultArgs = append(faultArgs, "-slow", "150ms")
		result["fault_mechanism"] = "kill only fixture-owned Coordinator, Agent, Sender and Receiver after partial verified progress; restart and resume saved state"
	}
	agent := f.start("agent-before", f.exe("agent"), faultArgs...)
	runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--tick", "25ms", "--timeout", "1s", "--run-timeout", "30s"})
	maxAttempts := "5"
	if scenario == "tamper" {
		maxAttempts = "1"
	}
	started := time.Now()
	owner := f.start("owner-before", f.exe("transfer-batch"), append(runArgs, "--max-attempts", maxAttempts)...)
	var recoveryStarted time.Time
	if scenario == "dropped-chunk" {
		eventually(t, 15, "authenticated timeout of dropped task", func() bool {
			saved, err := scheduler.LoadCheckpointWithMetadata(filepath.Join(state, "security.checkpoint.json"), "batch-"+plan.BatchID, plan.BatchID, scheduler.CheckpointMetadata{ManifestDigest: plan.Digest(), AuthKey: secret})
			return err == nil && saved.Agents[k.agentID] != nil && saved.Agents[k.agentID].Timeout >= 1
		})
		// Leave the original honest worker alive: only its first task is
		// dropped; killing it could create a second unrelated lost task.
		f.start("agent-honest-alternate", f.exe("agent"), agentArgs(honestID, honestKeyID, honestKey)...)
	} else if scenario == "process-restart" {
		client := &http.Client{Timeout: time.Second}
		eventually(t, 15, "partial verified progress before crash", func() bool {
			s, err := batch.FetchVerifiedFileStatus(context.Background(), client, "http://"+receiverAddress, plan, entry, m, secret)
			return err == nil && !s.FinalFileVerified && len(s.VerifiedChunks) >= 2 && len(s.VerifiedChunks) < chunks
		})
		owner.stop()
		agent.stop()
		before, err := batch.FetchVerifiedFileStatus(context.Background(), client, "http://"+receiverAddress, plan, entry, m, secret)
		must(t, err)
		if before.FinalFileVerified || len(before.VerifiedChunks) < 2 || !transfercrypto.VerifyStatusSignature(secret, before.AuthFields(), before.Signature) {
			t.Fatal("restart must preserve actual authenticated partial progress")
		}
		f.json("status-before-restart.json", before)
		result["preserved_verified_chunks"] = len(before.VerifiedChunks)
		sender.stop()
		receiver.stop()
		recoveryStarted = time.Now()
		f.start("sender-after", f.exe("transfer-batch"), senderArgs...)
		f.start("receiver-after", f.exe("transfer-batch"), receiverArgs...)
		waitTCP(t, senderAddress)
		waitTCP(t, receiverAddress)
		f.start("agent-after", f.exe("agent"), agentArgs(honestID, honestKeyID, honestKey)...)
		owner = f.start("owner-resumed", f.exe("transfer-batch"), append(runArgs, "--max-attempts", "5", "--resume")...)
		result["recovery_duration_definition"] = "wall clock from restart initiation through independent attestation and exact final-byte verification, includes process startup"
	} else if scenario == "tamper" {
		f.wait(owner, 35, false)
		result["fault_phase_expected_failure"] = true
		result["fault_phase_status"] = "failed"
		result["fault_phase_exit_code"] = owner.cmd.ProcessState.ExitCode()
		flushTaskCallbacks(t, resultNC)
		initial := results()
		if len(initial) != chunks {
			t.Fatalf("expected all %d bounded first-phase attempts; observed %d", chunks, len(initial))
		}
		rejected := 0
		for _, r := range initial {
			if r.Status == protocol.ResultRejected {
				rejected++
				result["actual_tamper_rejection_reason"] = r.Reason
			}
		}
		if rejected != 1 {
			t.Fatalf("expected exactly one actual tamper rejection, observed %d", rejected)
		}
		result["expected_fault_phase_failure"] = "retry budget 1 exhausted for the signed tampered chunk; retained owner-before.log"
		agent.stop()
		recoveryStarted = time.Now()
		f.start("agent-honest-rescue", f.exe("agent"), agentArgs(honestID, honestKeyID, honestKey)...)
		owner = f.start("owner-resumed", f.exe("transfer-batch"), append(runArgs, "--max-attempts", "5", "--resume")...)
		result["recovery_duration_definition"] = "wall clock from starting distinct honest recovery Agent through independent attestation and exact final-byte verification"
	}
	f.wait(owner, 35, true)
	result["completion_phase_status"] = "passed"
	result["completion_phase_exit_code"] = owner.cmd.ProcessState.ExitCode()
	flushTaskCallbacks(t, nc)
	flushTaskCallbacks(t, resultNC)
	f.wait(f.start("verify", f.exe("transfer-batch"), args([]string{"verify"}, common, k.trust(), []string{"--dest-root", destination})...), 10, true)
	receipt, err := batch.Verify(state, destination, secret, k.security)
	must(t, err)
	if receipt.ReceiverAttestation == nil || len(receipt.ReceiverAttestation.Files) != 1 {
		t.Fatal("independent final Receiver attestation missing")
	}
	got, err := os.ReadFile(filepath.Join(destination, "fault-drill.bin"))
	must(t, err)
	if !bytes.Equal(data, got) {
		t.Fatal("final bytes differ from independent deterministic payload oracle")
	}
	verifiedAt := time.Now()
	result["wall_duration_ms"] = float64(verifiedAt.Sub(started).Microseconds()) / 1000
	if !recoveryStarted.IsZero() {
		result["recovery_duration_ms"] = float64(verifiedAt.Sub(recoveryStarted).Microseconds()) / 1000
		result["recovery_started_at"], result["recovery_verified_at"] = recoveryStarted.UTC(), verifiedAt.UTC()
	}
	// Full captured results include transient capability credentials, so keep
	// them private. Public outputs contain only counts and verified signatures.
	f.write(filepath.Join(f.private, "actual-results.json"), roundFiveJSON(t, results()))
	f.json("actual-assignments.json", assignments())
	for _, r := range results() {
		public, err := k.security.AgentKeys.PublicKey(r.AgentID, r.AgentKeyID, r.CompletedAt)
		must(t, err)
		if !transfercrypto.VerifyAgentResultSignature(public, r) {
			t.Fatal("actual Agent result signature failed independent verification")
		}
		if r.Receipt == nil {
			t.Fatal("actual result lacks Receiver receipt")
		}
		must(t, scheduler.VerifyReceiptForResult(r, m, secret))
		receiverPublic, err := k.security.ReceiverEvidenceKeys.PublicKey(r.Receipt.DestinationID, r.Receipt.ReceiverKeyID, r.CompletedAt)
		must(t, err)
		if !transfercrypto.VerifyReceiverReceipt(receiverPublic, *r.Receipt) || r.Receipt.ContentProof == nil || !transfercrypto.VerifyAgentDeliveryClaimSignature(public, *r.Receipt.ContentProof) {
			t.Fatal("actual Receiver signature or signed submitted-content proof failed")
		}
	}
	checkpoint, err := scheduler.LoadCheckpointWithMetadata(filepath.Join(state, "security.checkpoint.json"), "batch-"+plan.BatchID, plan.BatchID, scheduler.CheckpointMetadata{ManifestDigest: plan.Digest(), AuthKey: secret})
	must(t, err)
	honest := checkpoint.Agents[honestID]
	if honest == nil {
		t.Fatal("honest Agent stats missing from authenticated checkpoint")
	}
	result["honest_agent_id"] = honestID
	result["honest_agent_false_security_penalties"] = honest.SecurityFailures
	result["honest_agent_security_trust"] = honest.SecurityTrust
	result["honest_agent_operational_failures"] = honest.TransportFailures
	result["honest_agent_timeouts"] = honest.Timeout
	result["honest_agent_reliability_penalty"] = honest.ReliabilityPenalty
	result["honest_agent_quarantined"] = honest.Quarantined
	if honest.SecurityFailures != 0 || honest.SecurityTrust != 1 || honest.Quarantined {
		t.Fatal("honest Agent received a false security penalty or quarantine")
	}
	honestStats := map[string]any{}
	for id, stats := range checkpoint.Agents {
		if scenario == "tamper" && id == k.agentID {
			continue
		}
		honestStats[id] = map[string]any{"security_failures": stats.SecurityFailures, "security_trust": stats.SecurityTrust, "quarantined": stats.Quarantined, "transport_failures": stats.TransportFailures, "timeouts": stats.Timeout, "reliability_penalty": stats.ReliabilityPenalty, "operational_reliability": stats.OperationalReliability, "completed": stats.Completed, "assigned": stats.Assigned}
		if stats.SecurityFailures != 0 || stats.SecurityTrust != 1 || stats.Quarantined {
			t.Fatalf("honest Agent %s received a false security penalty", id)
		}
	}
	result["all_honest_agent_stats"] = honestStats
	if scenario == "dropped-chunk" {
		result["original_dropped_agent_id"] = k.agentID
		result["alternate_recovery_agent_id"] = honestID
	}
	if scenario == "tamper" && checkpoint.Agents[k.agentID].SecurityFailures != 1 {
		t.Fatal("actual signed content fault must have exactly one authenticated security failure")
	}
	events, err := os.Open(filepath.Join(state, "events.jsonl"))
	must(t, err)
	analysis, err := metrics.AnalyzeJSONLWithAuditKey(events, nil, secret)
	_ = events.Close()
	must(t, err)
	f.json("authenticated-event-analysis.json", analysis)
	if !analysis.EventChainValidated || !analysis.EventChainValid || !analysis.AuditMACValidated || !analysis.AuditMACValid || analysis.EventChainErrors != 0 || analysis.AuditMACErrors != 0 {
		t.Fatal("saved Coordinator event chain or audit MAC failed")
	}
	// Count published retry bytes directly: a dropped task had no observed
	// upload, so assignment bytes must never be described as real wire traffic.
	retried, retryBytes, retryEncodedBytes, retryChunks := 0, int64(0), int64(0), map[int]bool{}
	for _, a := range assignments() {
		if a.Attempt > 1 {
			retried++
			retryChunks[a.Index] = true
			retryBytes += m.Chunks[a.Index].PlaintextSize
			retryEncodedBytes += m.Chunks[a.Index].Size
		}
	}
	result["retry_publications"], result["retransmitted_chunks"], result["retransmitted_logical_bytes"] = retried, len(retryChunks), retryBytes
	result["retransmitted_encoded_assignment_bytes"] = retryEncodedBytes
	eventCounts := map[string]int{}
	file, err := os.Open(filepath.Join(state, "events.jsonl"))
	must(t, err)
	decoder := json.NewDecoder(file)
	for {
		var event metrics.Event
		if err := decoder.Decode(&event); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		eventCounts[event.Type]++
		if recoveryStarted.IsZero() && ((scenario == "delay" && event.Type == "task_published") || (scenario == "dropped-chunk" && event.Type == "lease_timeout")) {
			recoveryStarted = event.Timestamp
		}
	}
	_ = file.Close()
	result["authenticated_event_counts"] = eventCounts
	if scenario == "dropped-chunk" && (retried < 1 || eventCounts["lease_timeout"] < 1) {
		t.Fatal("deterministic dropped task did not produce an actual timeout and retry")
	}
	if scenario == "delay" {
		if retried != 0 {
			t.Fatal("sub-lease honest delay unexpectedly caused retries")
		}
		for _, r := range results() {
			if r.DurationMS < 150 {
				t.Fatal("actual Agent processing duration did not include injected 150ms delay")
			}
		}
	}
	// Saved-state Replay is independent of live processes and consumes the same
	// authenticated Recorder events, without inventing results from checkpoints.
	pages, err := roundFiveSavedReplay(state, secret, k.security)
	must(t, err)
	facts := pages[len(pages)-1].Facts
	expectedVerified := facts.VerifiedTransitions == chunks
	if scenario == "process-restart" {
		// A Receiver commit immediately before the Coordinator crash may lack
		// a result event. Replay correctly leaves that transition unknown.
		expectedVerified = facts.VerifiedTransitions >= 2 && facts.VerifiedTransitions <= chunks
		result["chunks_verified_by_reconciliation_without_result_transition"] = chunks - facts.VerifiedTransitions
	}
	if !expectedVerified || facts.RetryPublications != retried || pages[0].Run.Completeness != "terminal_event_observed" {
		t.Fatalf("saved Replay counters differ: %#v; expected %d verified and %d retries", facts, chunks, retried)
	}
	if (scenario == "tamper" && facts.AuthenticatedRejections != 1) || ((scenario == "tamper" || scenario == "process-restart") && facts.ResumeObservations < 1) {
		t.Fatal("saved Replay lost actual authenticated rejection or resume")
	}
	f.json("saved-state-replay.json", pages)
	result["replay_facts"], result["replay_digest"] = facts, pages[0].Run.Digest
	result["actual_agent_receiver_signatures_verified"] = true
	result["event_chain_and_audit_mac_verified"] = true
	result["final_receiver_attestation_and_exact_bytes_verified"] = true
	result["saved_state_replay_verified"] = true
	// Delay/drop have no restarted recovery phase. Measure first observed
	// assignment or lease expiry through verified final bytes from actual events.
	if scenario == "delay" || scenario == "dropped-chunk" {
		if recoveryStarted.IsZero() {
			t.Fatal("required actual recovery-start observation absent")
		}
		result["recovery_started_at"], result["recovery_verified_at"] = recoveryStarted.UTC(), verifiedAt.UTC()
		result["recovery_duration_ms"] = float64(verifiedAt.Sub(recoveryStarted).Microseconds()) / 1000
		if scenario == "delay" {
			result["recovery_duration_definition"] = "wall clock from first authenticated assignment through final exact-byte verification under delay; workload completion, not outage recovery"
		} else {
			result["recovery_duration_definition"] = "wall clock from first authenticated lease-timeout event through independent attestation and exact final-byte verification"
		}
	}
	result["status"], result["reason"] = "passed", "actual bounded fault observed and exact final content independently verified"
	t.Logf("%s: %d retry publications, %d retry logical bytes, honest false security penalties=%d; Replay %s", scenario, retried, retryBytes, honest.SecurityFailures, state)
}

func roundFiveJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.MarshalIndent(v, "", "  ")
	must(t, err)
	return append(data, '\n')
}

func roundFiveSavedReplay(state string, secret []byte, security batch.SecurityOptions) ([]transferctl.ConsoleReplayPage, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	catalog, err := transferctl.NewReplayCatalog(transferctl.ReplayOptions{Root: state, Secret: secret, Security: security})
	if err != nil {
		return nil, err
	}
	defer catalog.Close()
	runs := catalog.List(ctx)
	if len(runs) != 1 || runs[0].State != "available" {
		return nil, fmt.Errorf("authentic saved state unavailable in Replay: %+v", runs)
	}
	var pages []transferctl.ConsoleReplayPage
	query := transferctl.ConsoleReplayQuery{}
	for {
		page, err := catalog.Page(ctx, runs[0].ID, query)
		if err != nil {
			return nil, err
		}
		pages = append(pages, page)
		if page.NextCursor == nil {
			return pages, nil
		}
		query.Cursor, query.Digest = *page.NextCursor, page.Run.Digest
	}
}
