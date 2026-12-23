package lifecycleintegration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

type roundTwoKeys struct {
	coordinator, receiver, agent, wrap, xpublic, xprivate string
	coordinatorRing, receiverRing, agentRing              string
	security                                              batch.SecurityOptions
	agentPublic                                           ed25519.PublicKey
}

func args(parts ...[]string) []string {
	var result []string
	for _, part := range parts {
		result = append(result, part...)
	}
	return result
}

func (f *fixture) identityKeys(name, id, keyID string) (string, string, *identity.Keyring, ed25519.PublicKey) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	must(f.t, err)
	privatePath := filepath.Join(f.private, name+".key")
	f.write(privatePath, []byte(transfercrypto.EncodeAgentPrivateKey(private)))
	now := time.Now().UTC().Add(-time.Minute)
	value := identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{{KeyID: keyID, AgentID: id, PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: now, ExpiresAt: now.Add(time.Hour), Status: identity.KeyActive}}}
	data, err := json.MarshalIndent(value, "", "  ")
	must(f.t, err)
	ringPath := filepath.Join(f.root, name+"-public.json")
	f.write(ringPath, data)
	ring, err := identity.Load(ringPath)
	must(f.t, err)
	return privatePath, ringPath, ring, public
}

func (f *fixture) roundTwoKeys() roundTwoKeys {
	var k roundTwoKeys
	k.coordinator, k.coordinatorRing, k.security.CoordinatorKeys, _ = f.identityKeys("coordinator", "coordinator-round2", "coordinator-key")
	k.receiver, k.receiverRing, k.security.ReceiverEvidenceKeys, _ = f.identityKeys("receiver-evidence", "receiver-smoke", "receiver-evidence-key")
	k.agent, k.agentRing, k.security.AgentKeys, k.agentPublic = f.identityKeys("agent", "round2-agent", "agent-key")
	k.xpublic, k.xprivate = f.receiverKeys()
	k.wrap = filepath.Join(f.private, "sender-wrap.key")
	f.write(k.wrap, []byte(base64.RawStdEncoding.EncodeToString(randomBytes(f.t, 32))))
	return k
}

func (k roundTwoKeys) trust() []string {
	return []string{"--coordinator-public-keyring", k.coordinatorRing, "--receiver-evidence-public-keyring", k.receiverRing, "--agent-public-keyring", k.agentRing}
}

func (k roundTwoKeys) prepare(version int, incremental bool) []string {
	result := args(k.trust(), []string{"--manifest-version", fmt.Sprint(version), "--encrypt-chunks", "--require-key-envelope", "--require-agent-signatures", "--require-evidence-provenance-v2", "--coordinator-id", "coordinator-round2", "--coordinator-key-id", "coordinator-key", "--coordinator-signing-key-file", k.coordinator, "--receiver-id", "receiver-smoke", "--receiver-evidence-key-id", "receiver-evidence-key", "--receiver-envelope-key-id", "receiver-smoke-key", "--receiver-public-keyring", k.xpublic, "--sender-wrap-key-file", k.wrap})
	if version == 4 {
		result = append(result, "--storage-profile", "erasure-coded", "--data-shards", "2", "--parity-shards", "1")
	}
	if incremental {
		result = append(result, "--allow-incremental-reuse")
	}
	return result
}

func (f *fixture) roundTwoAgent(k roundTwoKeys, natsURL, secretFile string, extra ...string) *child {
	heartbeatFile := filepath.Join(f.private, "agent-heartbeat.key")
	f.write(heartbeatFile, []byte(base64.RawStdEncoding.EncodeToString(randomBytes(f.t, 32))))
	return f.start("agent", f.exe("agent"), args([]string{"-id", "round2-agent", "-nats", natsURL, "-heartbeat-key-file", heartbeatFile, "-workers", "2", "-agent-key-file", k.agent, "-agent-key-id", "agent-key", "-evidence-provenance-v2"}, extra)...)
}

func (f *fixture) secureBatch(k roundTwoKeys, version int, source, destination, state, secretFile, natsURL, label string, incremental bool) (*batch.Plan, *batch.CompletionReceipt, []taskRecord) {
	f.t.Helper()
	common := []string{"--state", state, "--secret-file", secretFile}
	prepare := args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "16384"}, k.prepare(version, incremental), []string{"."})
	f.wait(f.start(label+"-prepare", f.exe("transfer-batch"), prepare...), 10, true)
	secret, err := os.ReadFile(secretFile)
	must(f.t, err)
	plan, err := batch.Load(state, secret, k.security)
	must(f.t, err)
	senderAddress, receiverAddress := freeAddress(f.t), freeAddress(f.t)
	senderArgs := args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap})
	receiverArgs := args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "replace"})
	if incremental {
		receiverArgs[len(receiverArgs)-1] = "incremental"
	}
	sender := f.start(label+"-sender", f.exe("transfer-batch"), senderArgs...)
	receiver := f.start(label+"-receiver", f.exe("transfer-batch"), receiverArgs...)
	waitTCP(f.t, senderAddress)
	waitTCP(f.t, receiverAddress)
	nc, snapshot := captureTasks(f.t, natsURL)
	runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "2", "--tick", "25ms", "--timeout", "5s", "--run-timeout", "30s"})
	f.wait(f.start(label+"-run", f.exe("transfer-batch"), runArgs...), 35, true)
	flushTaskCallbacks(f.t, nc)
	observed := snapshot()
	nc.Close()
	f.json(label+"-assignments.json", observed)
	f.wait(f.start(label+"-verify", f.exe("transfer-batch"), args([]string{"verify"}, common, k.trust(), []string{"--dest-root", destination})...), 10, true)
	receipt, err := batch.Verify(state, destination, secret, k.security)
	must(f.t, err)
	if receipt.Version != batch.SecureVersion || receipt.ReceiverAttestation == nil || len(receipt.Files) != len(plan.Entries) || len(receipt.ReceiverAttestation.Files) != len(plan.Entries) {
		f.t.Fatal("secure completion does not cover the exact signed plan")
	}
	for _, entry := range plan.Entries {
		m, err := batch.LoadFile(state, entry, secret)
		must(f.t, err)
		if m.FormatVersion != version || !m.Encryption.Enabled || m.KeyEnvelope == nil || m.KeyEnvelope.ReceiverID != "receiver-smoke" {
			f.t.Fatal("batch silently changed the encrypted manifest mode or Receiver binding")
		}
	}
	sender.stop()
	receiver.stop()
	return plan, receipt, observed
}

func receiptWithKnownSecret(r *batch.CompletionReceipt, secret []byte) []byte {
	r.MAC = ""
	data, _ := json.Marshal(r)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("secure-transfer-batch-receipt-v1\x00"))
	m.Write(data)
	r.MAC = hex.EncodeToString(m.Sum(nil))
	data, _ = json.MarshalIndent(r, "", "  ")
	return data
}

func captureResults(t *testing.T, url string) (*nats.Conn, func() []protocol.ChunkResult) {
	nc, err := nats.Connect(url)
	must(t, err)
	t.Cleanup(nc.Close)
	var mu sync.Mutex
	var values []protocol.ChunkResult
	_, err = nc.Subscribe(protocol.SubjectChunkResults, func(msg *nats.Msg) {
		var value protocol.ChunkResult
		if json.Unmarshal(msg.Data, &value) == nil {
			mu.Lock()
			values = append(values, value)
			mu.Unlock()
		}
	})
	must(t, err)
	must(t, nc.Flush())
	return nc, func() []protocol.ChunkResult {
		mu.Lock()
		defer mu.Unlock()
		return append([]protocol.ChunkResult(nil), values...)
	}
}

func TestRoundTwoEncryptedBatchSecurity(t *testing.T) {
	for _, version := range []int{3, 4} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			f := newFixture(t, fmt.Sprintf("secure-v%d", version))
			secret, secretFile := f.secret()
			k := f.roundTwoKeys()
			source, destination, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
			must(t, os.Mkdir(source, 0700))
			must(t, os.Mkdir(destination, 0700))
			f.write(filepath.Join(source, "alpha.bin"), randomBytes(t, 65537))
			f.write(filepath.Join(source, "beta.bin"), randomBytes(t, 32769))
			natsURL := f.nats()
			nc, results := captureResults(t, natsURL)
			f.roundTwoAgent(k, natsURL, secretFile)
			plan, receipt, observed := f.secureBatch(k, version, source, destination, state, secretFile, natsURL, "encrypted", false)
			flushTaskCallbacks(t, nc)
			accepted := 0
			for _, result := range results() {
				if result.Status != protocol.ResultAccepted && result.Status != protocol.ResultCompleted {
					continue
				}
				if result.ProtocolVersion < 2 || !transfercrypto.VerifyAgentResultSignature(k.agentPublic, result) || result.Receipt == nil || result.Receipt.ProtocolVersion < 3 || result.Receipt.ContentProof == nil || result.Receipt.ReceiverSignature == "" || !transfercrypto.VerifyAgentDeliveryClaimSignature(k.agentPublic, *result.Receipt.ContentProof) {
					t.Fatal("successful transfer lacks signed actual-content provenance")
				}
				accepted++
			}
			if accepted == 0 || len(observed) == 0 {
				t.Fatal("encrypted test did not observe real chunk transport")
			}
			original, err := os.ReadFile(filepath.Join(state, "receipt.json"))
			must(t, err)
			f.write(filepath.Join(f.root, "completion-receipt.json"), original)
			negative := []struct {
				name, reason string
				alter        func(*batch.CompletionReceipt)
			}{
				{"signature-tamper", "Ed25519 signature invalid", func(r *batch.CompletionReceipt) { r.ReceiverAttestation.Files[0].Disposition = "existing-reuse" }},
				{"omitted-file", "coverage mismatch", func(r *batch.CompletionReceipt) { r.ReceiverAttestation.Files = r.ReceiverAttestation.Files[:1] }},
				{"cross-batch-replay", "identity or coverage mismatch", func(r *batch.CompletionReceipt) { r.ReceiverAttestation.BatchID = "different-batch" }},
				{"wrong-receipt-version", "receipt authentication failed", func(r *batch.CompletionReceipt) { r.Version = 99 }},
			}
			for _, test := range negative {
				var changed batch.CompletionReceipt
				must(t, json.Unmarshal(original, &changed))
				test.alter(&changed)
				forged := receiptWithKnownSecret(&changed, secret)
				f.write(filepath.Join(state, "receipt.json"), forged)
				_, err := batch.Verify(state, destination, secret, k.security)
				if err == nil || !strings.Contains(err.Error(), test.reason) {
					t.Fatalf("%s: expected independent rejection %q, got %v", test.name, test.reason, err)
				}
				f.json(test.name+"-rejection.json", map[string]any{"rejected": true, "reason": err.Error(), "outer_mac_recomputed_with_known_transfer_secret": true})
			}
			f.write(filepath.Join(state, "receipt.json"), original)
			must(t, batch.VerifyBatchAttestation(plan, receipt.ReceiverAttestation, secret, k.security, "", receipt.CreatedAt))
			otherState := filepath.Join(f.root, "other-batch-state")
			f.wait(f.start("other-batch-prepare", f.exe("transfer-batch"), args([]string{"prepare", "--source-root", source, "--state", otherState, "--secret-file", secretFile, "--chunk-size", "16384"}, k.prepare(version, false), []string{"."})...), 10, true)
			otherPlan, err := batch.Load(otherState, secret, k.security)
			must(t, err)
			if otherPlan.BatchID == plan.BatchID {
				t.Fatal("independent prepared snapshots reused a batch identity")
			}
			err = batch.VerifyBatchAttestation(otherPlan, receipt.ReceiverAttestation, secret, k.security, "", receipt.CreatedAt)
			if err == nil || !strings.Contains(err.Error(), "identity or coverage mismatch") {
				t.Fatalf("genuine signed attestation replay across prepared batches was accepted: %v", err)
			}
			f.json("genuine-cross-batch-replay-rejection.json", map[string]any{"rejected": true, "original_batch_id": plan.BatchID, "new_batch_id": otherPlan.BatchID, "reason": err.Error()})
			invalid := f.start("unsupported-version", f.exe("transfer-batch"), args([]string{"prepare", "--source-root", source, "--state", filepath.Join(f.root, "unsupported-state"), "--secret-file", secretFile}, k.prepare(99, false))...)
			f.wait(invalid, 10, false)
			log, err := os.ReadFile(filepath.Join(f.root, "unsupported-version.log"))
			must(t, err)
			if !strings.Contains(strings.ToLower(string(log)), "manifest version must be 2, 3 or 4") {
				t.Fatal("unsupported version failed without an explicit version diagnostic")
			}
			f.json("result.json", map[string]any{"passed": true, "manifest_version": version, "encrypted": true, "independent_receiver_ed25519_verified": true, "signed_provenance_results": accepted, "assignments": len(observed), "files": len(plan.Entries), "tamper_omission_cross_batch_and_wrong_version_rejected": true})
		})
	}
}

func TestRoundTwoIncrementalRepair(t *testing.T) {
	f := newFixture(t, "incremental")
	_, secretFile := f.secret()
	k := f.roundTwoKeys()
	source, destination := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	for _, name := range []string{"changed.bin", "missing.bin", "damaged.bin"} {
		f.write(filepath.Join(source, name), randomBytes(t, 65536))
	}
	natsURL := f.nats()
	f.roundTwoAgent(k, natsURL, secretFile)
	phase := func(name string, expected map[string]bool) {
		state := filepath.Join(f.root, "state-"+name)
		plan, receipt, tasks := f.secureBatch(k, 3, source, destination, state, secretFile, natsURL, name, true)
		entries := map[string]batch.Entry{}
		for _, entry := range plan.Entries {
			entries[entry.FileID] = entry
		}
		seen := map[string]bool{}
		for _, task := range tasks {
			entry, ok := entries[task.FileID]
			file := entry.RelativePath
			if !ok || task.SessionID != entry.SessionID || task.Index < 0 || task.Index >= entry.TotalChunks || !expected[file] {
				t.Fatalf("incremental %s assigned unchanged/unknown file %+v", name, task)
			}
			seen[file] = true
		}
		if len(seen) != len(expected) {
			t.Fatalf("incremental %s sent files %v, expected %v", name, seen, expected)
		}
		for _, file := range receipt.Files {
			want := batch.VerificationExistingReuse
			if expected[file.Entry.RelativePath] {
				want = batch.VerificationTransferred
			}
			if file.Verification == nil || file.Verification.Disposition != want {
				t.Fatalf("incremental %s wrong disposition for %s", name, file.Entry.RelativePath)
			}
		}
		f.json(name+"-result.json", map[string]any{"passed": true, "assignments": len(tasks), "transferred_files": seen, "receipt_files": len(receipt.Files), "batch_id": plan.BatchID})
	}
	phase("initial", map[string]bool{"changed.bin": true, "missing.bin": true, "damaged.bin": true})
	phase("unchanged", map[string]bool{})
	changed := filepath.Join(source, "changed.bin")
	info, err := os.Stat(changed)
	must(t, err)
	content, err := os.ReadFile(changed)
	must(t, err)
	content[0] ^= 1
	f.write(changed, content)
	must(t, os.Chtimes(changed, info.ModTime(), info.ModTime()))
	phase("same-metadata-source-change", map[string]bool{"changed.bin": true})
	must(t, os.Remove(filepath.Join(destination, "missing.bin")))
	damaged := filepath.Join(destination, "damaged.bin")
	info, err = os.Stat(damaged)
	must(t, err)
	content, err = os.ReadFile(damaged)
	must(t, err)
	content[len(content)-1] ^= 1
	f.write(damaged, content)
	must(t, os.Chtimes(damaged, info.ModTime(), info.ModTime()))
	phase("destination-missing-corrupt", map[string]bool{"missing.bin": true, "damaged.bin": true})
	retained, err := os.ReadFile(filepath.Join(destination, "changed.bin"))
	must(t, err)
	must(t, os.Remove(changed))
	phase("source-removed", map[string]bool{})
	stillThere, err := os.ReadFile(filepath.Join(destination, "changed.bin"))
	must(t, err)
	if !bytes.Equal(retained, stillThere) {
		t.Fatal("source removal deleted or changed the existing destination")
	}
	for _, name := range []string{"missing.bin", "damaged.bin"} {
		must(t, os.Remove(filepath.Join(source, name)))
	}
	phase("empty-source-no-delete", map[string]bool{})
	for _, name := range []string{"changed.bin", "missing.bin", "damaged.bin"} {
		_, err := os.Stat(filepath.Join(destination, name))
		must(t, err)
	}
	f.json("result.json", map[string]any{"passed": true, "unchanged_assignments": 0, "single_changed_file_only": true, "missing_and_corrupt_targets_repaired": true, "removed_source_destination_retained": true, "complete_independent_receipts_every_phase": true})
}

func TestRoundTwoBrowserControls(t *testing.T) {
	f := newFixture(t, "console-browser")
	secret, secretFile := f.secret()
	k := f.roundTwoKeys()
	packagePath := os.Getenv("TRANSFER_PLAYWRIGHT_PACKAGE")
	scriptPath := os.Getenv("TRANSFER_CONSOLE_BROWSER_SCRIPT")
	if packagePath == "" || scriptPath == "" {
		t.Fatal("browser smoke requires explicit existing Playwright package and browser script")
	}
	node, err := exec.LookPath("node")
	must(t, err)
	source, destination, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	for _, name := range []string{"foreground.bin", "background.bin"} {
		f.write(filepath.Join(source, name), randomBytes(t, 1<<20))
	}
	common := []string{"--state", state, "--secret-file", secretFile}
	f.wait(f.start("prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "32768"}, k.prepare(3, false), []string{"."})...), 10, true)
	plan, err := batch.Load(state, secret, k.security)
	must(t, err)
	senderAddress, receiverAddress, consoleAddress := freeAddress(t), freeAddress(t), freeAddress(t)
	f.start("sender", f.exe("transfer-batch"), args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap, "--rate", "131072", "--burst", "4096"})...)
	receiverProcess := f.start("receiver", f.exe("transfer-batch"), args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "fail"})...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	f.roundTwoAgent(k, natsURL, secretFile)
	nc, tasks := captureTasks(t, natsURL)
	tokenFile := filepath.Join(f.private, "console-control.key")
	token, err := batch.LoadControlToken(tokenFile, true)
	must(t, err)
	control, err := batch.OpenControl(state, plan, token)
	must(t, err)
	runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--rate", "131072", "--tick", "25ms", "--timeout", "5s", "--run-timeout", "100s", "--control-token-file", tokenFile})
	owner := f.start("owner-before", f.exe("transfer-batch"), runArgs...)
	eventually(t, 10, "connected scheduler owner", func() bool {
		value, err := control.Snapshot()
		return err == nil && value.Connected(time.Now())
	})
	f.start("console", f.exe("transferctl"), "console", "--state", state, "--secret-file", secretFile, "--control-token-file", tokenFile, "--coordinator-keyring", k.coordinatorRing, "--receiver", "http://"+receiverAddress, "--listen", consoleAddress, "--refresh", "100ms")
	waitTCP(t, consoleAddress)
	output := filepath.Join(f.root, "browser")
	must(t, os.Mkdir(output, 0700))
	// These are private per-process environment values, never command arguments or public logs.
	previous := map[string]string{}
	for key, value := range map[string]string{"TRANSFER_CONSOLE_URL": "http://" + consoleAddress, "TRANSFER_CONSOLE_OUTPUT": output, "TRANSFER_CONSOLE_TOKEN_FILE": tokenFile} {
		previous[key] = os.Getenv(key)
		must(t, os.Setenv(key, value))
	}
	browser := f.start("browser", node, "--preserve-symlinks", "--preserve-symlinks-main", scriptPath)
	t.Cleanup(func() {
		select {
		case <-browser.done:
			return
		default:
		}
		_ = os.WriteFile(filepath.Join(output, "browser-stop.request"), []byte("fixture cleanup\n"), 0600)
		select {
		case <-browser.done:
		case <-time.After(5 * time.Second):
			browser.stop()
		}
	})
	for key, value := range previous {
		must(t, os.Setenv(key, value))
	}
	eventually(t, 45, "browser paused-owner restart request", func() bool {
		select {
		case <-browser.done:
			t.Fatalf("browser exited before restart handshake; logs in %s", f.root)
		default:
		}
		_, err := os.Stat(filepath.Join(output, "owner-restart.request"))
		return err == nil
	})
	paused, err := control.Snapshot()
	must(t, err)
	if paused.Batch.Phase != "paused" || paused.InFlight("") != 0 {
		t.Fatal("browser pause did not reach the actual drained scheduler state")
	}
	flushTaskCallbacks(t, nc)
	before := len(tasks())
	duplicate := f.start("duplicate-owner-rejected", f.exe("transfer-batch"), append(runArgs, "--resume")...)
	f.wait(duplicate, 10, false)
	log, err := os.ReadFile(filepath.Join(f.root, "duplicate-owner-rejected.log"))
	must(t, err)
	if !strings.Contains(string(log), "another") || !strings.Contains(string(log), "process") {
		t.Fatal("duplicate owner failed without an ownership-conflict diagnostic")
	}
	owner.stop()
	var withoutControl []string
	for i := 0; i < len(runArgs); i++ {
		if runArgs[i] == "--control-token-file" {
			i++
			continue
		}
		withoutControl = append(withoutControl, runArgs[i])
	}
	f.wait(f.start("control-token-omission-rejected", f.exe("transfer-batch"), append(withoutControl, "--resume")...), 10, false)
	omissionLog, err := os.ReadFile(filepath.Join(f.root, "control-token-omission-rejected.log"))
	must(t, err)
	if !strings.Contains(string(omissionLog), "saved console controls require --control-token-file") {
		t.Fatal("persisted pause could be bypassed by omitting its control token")
	}
	owner = f.start("owner-after", f.exe("transfer-batch"), append(runArgs, "--resume")...)
	eventually(t, 10, "paused restart owner connected", func() bool {
		value, err := control.Snapshot()
		return err == nil && value.Owner != paused.Owner && value.Connected(time.Now()) && value.Batch.Phase == "paused" && value.InFlight("") == 0
	})
	time.Sleep(250 * time.Millisecond)
	flushTaskCallbacks(t, nc)
	if len(tasks()) != before {
		t.Fatal("restarted paused owner admitted new work without explicit resume")
	}
	f.write(filepath.Join(output, "owner-restart.ready"), []byte("paused owner restarted without new tasks\n"))
	eventually(t, 75, "completed browser requests Receiver-offline truth check", func() bool {
		select {
		case <-browser.done:
			t.Fatalf("browser exited before offline truth-check handshake; logs in %s", f.root)
		default:
		}
		_, err := os.Stat(filepath.Join(output, "receiver-offline.request"))
		return err == nil
	})
	receiverProcess.stop()
	f.write(filepath.Join(output, "receiver-offline.ready"), []byte("owned Receiver stopped after successful completion\n"))
	f.wait(browser, 20, true)
	f.wait(owner, 10, true)
	f.wait(f.start("verify", f.exe("transfer-batch"), args([]string{"verify"}, common, k.trust(), []string{"--dest-root", destination})...), 10, true)
	_, err = batch.Verify(state, destination, secret, k.security)
	must(t, err)
	flushTaskCallbacks(t, nc)
	f.json("assignments.json", tasks())
	f.json("result.json", map[string]any{"passed": true, "browser_buttons_real_backend": true, "paused_owner_restart_assignments": 0, "duplicate_owner_rejected": true, "control_token_omission_cannot_bypass_pause": true, "final_receiver_receipt_and_disk_hashes_verified": true, "screenshots_directory": "browser", "total_assignments": len(tasks())})
}

func collectMessages[T any](t *testing.T, nc *nats.Conn, subjects ...string) func() []T {
	t.Helper()
	var mu sync.Mutex
	var values []T
	for _, subject := range subjects {
		_, err := nc.Subscribe(subject, func(msg *nats.Msg) {
			if msg.Subject == taskack.Subject && (subject == protocol.SubjectChunkTasks || subject == protocol.SubjectChunkTasks+".*") {
				return
			}
			var value T
			if err := json.Unmarshal(msg.Data, &value); err == nil {
				if task, ok := any(value).(protocol.ChunkTask); ok && (task.FileID == "" || task.SessionID == "" || task.Attempt <= 0 || task.Chunk.Nonce == "") {
					t.Errorf("invalid typed chunk task on subject %q", msg.Subject)
					return
				}
				mu.Lock()
				values = append(values, value)
				mu.Unlock()
			} else {
				t.Errorf("invalid typed fixture message on subject %q", msg.Subject)
			}
		})
		must(t, err)
	}
	must(t, nc.Flush())
	return func() []T {
		mu.Lock()
		defer mu.Unlock()
		return append([]T(nil), values...)
	}
}

func countingSender(t *testing.T, base string) (string, func() map[string]int) {
	t.Helper()
	backend, err := url.Parse(base)
	must(t, err)
	proxy := httputil.NewSingleHostReverseProxy(backend)
	var mu sync.Mutex
	counts := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/chunk") {
			mu.Lock()
			counts[r.URL.Query().Get("chunk_index")]++
			mu.Unlock()
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		copy := map[string]int{}
		for key, value := range counts {
			copy[key] = value
		}
		return copy
	}
}

func TestRoundTwoControlCrashWindows(t *testing.T) {
	for _, window := range []string{"before-publication", "offline-result"} {
		t.Run(window, func(t *testing.T) {
			f := newFixture(t, "control-crash-"+window)
			secret, secretFile := f.secret()
			k := f.roundTwoKeys()
			source, destination, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
			must(t, os.Mkdir(source, 0700))
			must(t, os.Mkdir(destination, 0700))
			f.write(filepath.Join(source, "two-chunks.bin"), randomBytes(t, 32768))
			common := []string{"--state", state, "--secret-file", secretFile}
			f.wait(f.start("prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "16384"}, k.prepare(3, false), []string{"."})...), 10, true)
			plan, err := batch.Load(state, secret, k.security)
			must(t, err)
			entry := plan.Entries[0]
			m, err := batch.LoadFile(state, entry, secret)
			must(t, err)
			senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
			f.start("sender", f.exe("transfer-batch"), args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap})...)
			f.start("receiver", f.exe("transfer-batch"), args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "fail"})...)
			waitTCP(t, senderAddress)
			waitTCP(t, receiverAddress)
			senderURL, fetchCounts := countingSender(t, "http://"+senderAddress)
			natsURL := f.nats()
			nc, err := nats.Connect(natsURL)
			must(t, err)
			t.Cleanup(nc.Close)
			tasks := collectMessages[protocol.ChunkTask](t, nc, protocol.SubjectChunkTasks, protocol.SubjectChunkTasks+".*")
			results := collectMessages[protocol.ChunkResult](t, nc, protocol.SubjectChunkResults)
			acks := collectMessages[taskack.DoneAck](t, nc, taskack.Subject)
			tokenFile := filepath.Join(f.private, "control.key")
			token, err := batch.LoadControlToken(tokenFile, true)
			must(t, err)
			control, err := batch.OpenControl(state, plan, token)
			must(t, err)
			runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", senderURL, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--tick", "25ms", "--timeout", "5s", "--run-timeout", "40s", "--control-token-file", tokenFile})
			var originalTask protocol.ChunkTask
			var oldAck taskack.DoneAck
			if window == "before-publication" {
				owner, value, err := control.Attach(time.Now().UTC())
				must(t, err)
				originalTask = protocol.ChunkTask{TraceID: "pre-publication-fixture", FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestDigest: entry.ManifestDigest, Attempt: 1, SenderURL: senderURL + "/files/" + entry.TaskID, ReceiverURL: "http://" + receiverAddress + "/files/" + entry.TaskID, AgentHint: "round2-agent", Chunk: m.Chunks[0], EvidenceProtocol: 2, EvidenceDestination: "receiver-smoke"}
				originalTask.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: m.FileID, FileVersion: m.FileVersion, SessionID: m.SessionID, ChunkIndex: 0, Attempt: 1, AssignedAgent: "round2-agent"})
				_, admitted, err := control.ReserveTask(owner, entry.TaskID, originalTask, time.Now().UTC())
				must(t, err)
				if !admitted {
					t.Fatal("pre-publication fixture could not persist its accepted reservation")
				}
				_, err = control.Command("", "pause", value.Generation, time.Now().UTC())
				must(t, err)
				must(t, control.Detach(owner))
				f.json("fixture-window.json", map[string]any{"kind": "persisted-reservation-before-NATS-publication", "published_before_restart": false})
				f.roundTwoAgent(k, natsURL, secretFile)
			} else {
				f.roundTwoAgent(k, natsURL, secretFile, "-slow", "1s")
				owner := f.start("owner-before", f.exe("transfer-batch"), runArgs...)
				eventually(t, 10, "one actual published assignment", func() bool { return len(tasks()) > 0 })
				value, err := control.Snapshot()
				must(t, err)
				if value.InFlight("") != 1 {
					t.Fatal("offline-result window did not have exactly one admitted task")
				}
				_, err = control.Command("", "pause", value.Generation, time.Now().UTC())
				must(t, err)
				owner.stop()
				eventually(t, 10, "real result and done acknowledgement while owner is offline", func() bool { return len(results()) > 0 && len(acks()) > 0 })
				flushTaskCallbacks(t, nc)
				originalTask = tasks()[0]
				oldAck = acks()[0]
				if (results()[0].Status != protocol.ResultAccepted && results()[0].Status != protocol.ResultCompleted) || fetchCounts()["0"] != 1 {
					t.Fatal("offline Agent did not finish one real successful payload")
				}
				f.json("fixture-window.json", map[string]any{"kind": "real-owner-kill-before-Agent-result", "original_result_published_while_owner_offline": true, "sender_chunk_zero_requests_before_restart": 1})
			}
			owner := f.start("owner-after", f.exe("transfer-batch"), append(runArgs, "--resume")...)
			eventually(t, 15, "restored owner drains original accepted work then remains paused", func() bool {
				value, err := control.Snapshot()
				return err == nil && value.Connected(time.Now()) && value.Batch.Phase == "paused" && value.InFlight("") == 0
			})
			flushTaskCallbacks(t, nc)
			if fetchCounts()["0"] != 1 || len(acks()) == 0 {
				t.Fatal("restored reservation did not finish exactly one payload fetch")
			}
			lastAck := acks()[len(acks())-1]
			must(t, taskack.Verify(lastAck, originalTask, nil, k.agentPublic, time.Now().UTC()))
			if window == "offline-result" {
				f.json("recovery-observations.json", map[string]any{"original_ack": oldAck, "latest_ack": lastAck, "results": results(), "sender_requests": fetchCounts()})
				if lastAck.RequestID == oldAck.RequestID || !lastAck.ConfirmedAt.After(oldAck.ConfirmedAt) || lastAck.ResultDigest != oldAck.ResultDigest {
					t.Fatal("cached task recovery did not produce a fresh independent acknowledgement of the original result")
				}
				for _, result := range results() {
					encoded, err := json.Marshal(result)
					must(t, err)
					digest := sha256.Sum256(encoded)
					if hex.EncodeToString(digest[:]) != oldAck.ResultDigest {
						t.Fatal("duplicate task refreshed or changed original signed result evidence")
					}
				}
			}
			for _, task := range tasks() {
				if taskack.DigestTask(task) != taskack.DigestTask(originalTask) {
					t.Fatal("paused recovery admitted different work instead of replaying the accepted task")
				}
			}
			value, err := control.Snapshot()
			must(t, err)
			_, err = control.Command("", "resume", value.Generation, time.Now().UTC())
			must(t, err)
			f.wait(owner, 20, true)
			_, err = batch.Verify(state, destination, secret, k.security)
			must(t, err)
			if fetchCounts()["0"] != 1 || fetchCounts()["1"] != 1 {
				t.Fatalf("control recovery retransferred verified bytes: %v", fetchCounts())
			}
			f.json("sender-request-counts.json", fetchCounts())
			f.json("result.json", map[string]any{"passed": true, "window": window, "first_payload_fetches": 1, "remaining_payload_fetches": 1, "fresh_independent_done_ack_verified": true, "paused_no_new_admissions": true, "explicit_resume_full_receipt_verified": true})
		})
	}
}
