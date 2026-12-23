package lifecycleintegration

import (
	"bytes"

	"encoding/base64"

	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

type roundThreeAssignment struct {
	TaskID    string `json:"task_id"`
	AgentID   string `json:"agent_id"`
	FileID    string `json:"file_id"`
	SessionID string `json:"session_id"`
	Index     int    `json:"index"`
	Attempt   int    `json:"attempt"`
}

// The supported legacy branch authenticates capacity with per-Agent heartbeat
// HMACs and verifies Receiver receipts, without enabling console controls or
// requiring an Agent result signature. Four chunks keep this compatibility
// regression bounded; it is not a throughput experiment.
func TestRoundThreeLegacyAuthenticatedNetworkFeedback(t *testing.T) {
	f := newFixture(t, "round3-legacy-authenticated-network")
	secret, secretFile := f.secret()
	source, destination, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	content := randomBytes(t, 2048)
	f.write(filepath.Join(source, "legacy.bin"), content)
	common := []string{"--state", state, "--secret-file", secretFile}
	f.wait(f.start("prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "512", "."})...), 10, true)
	p, e := batch.Load(state, secret)
	must(t, e)
	if p.Version != batch.Version || len(p.Entries) != 1 {
		t.Fatal("fixture did not prepare four legacy chunks")
	}
	m, e := batch.LoadFile(state, p.Entries[0], secret)
	must(t, e)
	if m.TotalChunks != 4 {
		t.Fatal("fixture must transfer exactly four manifest chunks")
	}
	senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
	f.start("sender", f.exe("transfer-batch"), args([]string{"serve-sender"}, common, []string{"--source-root", source, "--listen", senderAddress})...)
	f.start("receiver", f.exe("transfer-batch"), args([]string{"serve-receiver"}, common, []string{"--dest-root", destination, "--listen", receiverAddress})...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	heartbeatFile := filepath.Join(f.private, "independent-heartbeat.key")
	f.write(heartbeatFile, []byte(base64.RawStdEncoding.EncodeToString(randomBytes(t, 32))))
	heartbeatRing := f.heartbeatRing("round3-legacy-agent", heartbeatFile)
	f.start("legacy-agent", f.exe("agent"), "-id", "round3-legacy-agent", "-nats", natsURL, "-workers", "2", "-heartbeat-key-file", heartbeatFile, "-slow", "30ms")
	owner := f.start("owner", f.exe("transfer-batch"), args([]string{"run"}, common, []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--heartbeat-keyring", heartbeatRing, "--require-authenticated-heartbeats", "--adaptive-network", "--max-inflight", "2", "--min-inflight", "1", "--network-feedback-interval", "100ms", "--network-feedback-cooldown", "200ms", "--network-feedback-warmup", "2", "--tick", "25ms", "--timeout", "3s", "--run-timeout", "10s"})...)
	f.wait(owner, 12, true)
	_, e = batch.Verify(state, destination, secret)
	must(t, e)
	got, e := os.ReadFile(filepath.Join(destination, "legacy.bin"))
	must(t, e)
	if !bytes.Equal(got, content) {
		t.Fatal("verified legacy final bytes differ")
	}
	feedback, e := qos.ReadCheckpointSnapshot(filepath.Join(state, "qos-network.checkpoint.json"), p.Digest(), secret)
	must(t, e)
	measurement := feedback.Global.Measured
	if measurement.VerifiedSamples != 4 || measurement.VerifiedBytes != 2048 || measurement.TransportLosses != 0 || measurement.ExcludedSamples != 0 {
		t.Fatalf("receipt-verified legacy samples did not enter feedback: %+v", measurement)
	}
	if a, ok := feedback.Agents["round3-legacy-agent"]; !ok || a.Measured.VerifiedSamples != 4 {
		t.Fatal("authenticated Agent feedback lost")
	}
	f.json("result.json", map[string]any{"passed": true, "legacy_v2": true, "control_enabled": false, "heartbeat_authentication": "independent-per-agent-HMAC", "receiver_receipts_and_final_hash_verified": true, "representation_bytes": measurement.VerifiedBytes, "verified_samples": measurement.VerifiedSamples, "performance_claim": "none"})
}

// This is a fresh opt-in process/browser fixture, separate from the round-two
// controls fixture and the unresolved historical 128-block timing observation.
func TestRoundThreeNativeConsole(t *testing.T) {
	f := newFixture(t, "round3-native-console")
	secret, secretFile := f.secret()
	k := f.roundTwoKeys()
	script := os.Getenv("TRANSFER_ROUND3_BROWSER_SCRIPT")
	if os.Getenv("TRANSFER_PLAYWRIGHT_PACKAGE") == "" || script == "" {
		t.Fatal("round-three browser fixture requires an existing Playwright package and explicit new browser script")
	}
	node, err := exec.LookPath("node")
	must(t, err)
	project, err := filepath.Abs(filepath.Join("..", ".."))
	must(t, err)
	source, destination := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	historyDirectory := filepath.Join(f.root, "receiver-history") // backend creates its private directory
	historyKeyFile := filepath.Join(f.private, "independent-history.key")
	f.write(historyKeyFile, []byte(base64.RawStdEncoding.EncodeToString(randomBytes(t, 32))))
	natsURL := f.nats()
	agent := f.roundTwoAgent(k, natsURL, secretFile, "-preflight-coordinator-public-keyring", k.coordinatorRing)
	firstBytes, secondBytes := randomBytes(t, 64<<10), randomBytes(t, 256<<10)

	path := filepath.Join(source, "versioned.bin")

	startVersion := func(label, state string, content []byte, controlled bool) (*batch.Plan, *child, *child, *child, string, string, string) {
		f.write(path, content)
		common := []string{"--state", state, "--secret-file", secretFile}
		f.wait(f.start(label+"-prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "16384"}, k.prepare(3, false), []string{"--require-capabilities", "."})...), 15, true)
		plan, err := batch.Load(state, secret, k.security)
		must(t, err)
		senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
		senderArgs := args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap})
		if controlled {
			senderArgs = append(senderArgs, "--rate", "65536", "--burst", "4096")
		}
		sender := f.start(label+"-sender", f.exe("transfer-batch"), senderArgs...)
		receiver := f.start(label+"-receiver", f.exe("transfer-batch"), args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "replace", "--history-directory", historyDirectory, "--history-key-file", historyKeyFile})...)
		waitTCP(t, senderAddress)
		waitTCP(t, receiverAddress)
		tokenFile := filepath.Join(f.private, label+"-console.key")
		runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--coordinator-signing-key-file", k.coordinator, "--max-inflight", "2", "--tick", "25ms", "--timeout", "5s", "--run-timeout", "60s"})
		if controlled {
			runArgs = append(runArgs, "--adaptive-network", "--min-inflight", "1", "--network-feedback-interval", "100ms", "--network-feedback-cooldown", "200ms", "--network-feedback-warmup", "2", "--rate", "65536", "--control-token-file", tokenFile)
		}
		owner := f.start(label+"-owner", f.exe("transfer-batch"), runArgs...)
		return plan, sender, receiver, owner, senderAddress, receiverAddress, tokenFile
	}
	firstState := filepath.Join(f.root, "state-first")
	firstPlan, firstSender, firstReceiver, firstOwner, _, _, _ := startVersion("first", firstState, firstBytes, false)
	f.wait(firstOwner, 45, true)
	firstReceipt, err := batch.Verify(firstState, destination, secret, k.security)
	must(t, err)
	if firstReceipt.ReceiverAttestation == nil {
		t.Fatal("first version lacks independent Receiver attestation")
	}
	firstSender.stop()
	firstReceiver.stop()

	state := filepath.Join(f.root, "state-second")
	nc, assignments := roundThreeCaptureTasks(t, natsURL)
	plan, _, _, owner, senderAddress, receiverAddress, tokenFile := startVersion("second", state, secondBytes, true)
	token, err := batch.LoadControlToken(tokenFile, false)
	eventually(t, 10, "console token created by active Coordinator", func() bool { token, err = batch.LoadControlToken(tokenFile, false); return err == nil })
	control, err := batch.OpenControl(state, plan, token)
	must(t, err)
	eventually(t, 10, "round-three scheduler connected", func() bool { s, e := control.Snapshot(); return e == nil && s.Connected(time.Now()) })
	consoleAddress := freeAddress(t)
	consoleArgs := []string{"console", "--state", state, "--secret-file", secretFile, "--control-token-file", tokenFile, "--coordinator-keyring", k.coordinatorRing, "--agent-public-keyring", k.agentRing, "--receiver-evidence-public-keyring", k.receiverRing, "--coordinator-signing-key-file", k.coordinator, "--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--source-root", source, "--destination-root", destination, "--nats", natsURL, "--history-management-key-file", historyKeyFile, "--listen", consoleAddress, "--refresh", "100ms"}
	f.start("console", f.exe("transferctl"), append(consoleArgs, "--comparison-work-root", filepath.Join(f.root, "comparison-jobs"), "--comparison-assets", f.bin, "--comparison-project-root", project, "--comparison-nats-server", roundThreeNATSExecutable(t))...)
	waitTCP(t, consoleAddress)
	deniedNATS, deniedPassword := roundThreeDeniedNATS(f)
	deniedAddress := freeAddress(t)
	deniedArgs := append([]string(nil), consoleArgs...)
	for i := range deniedArgs {
		if deniedArgs[i] == "--nats" {
			deniedArgs[i+1] = deniedNATS
		}
		if deniedArgs[i] == "--listen" {
			deniedArgs[i+1] = deniedAddress
		}
	}
	priorPassword := os.Getenv("NATS_PASSWORD")
	must(t, os.Setenv("NATS_PASSWORD", deniedPassword))
	f.start("console-denied-acl", f.exe("transferctl"), append(deniedArgs, "--nats-user", "preflight-denied")...)
	must(t, os.Setenv("NATS_PASSWORD", priorPassword))
	waitTCP(t, deniedAddress)
	output := filepath.Join(f.root, "browser")
	must(t, os.Mkdir(output, 0700))
	f.json("browser-fixture.json", map[string]any{"task_id": plan.Entries[0].TaskID, "first_blake3": firstPlan.Entries[0].FinalHash, "second_blake3": plan.Entries[0].FinalHash, "first_batch_id": firstPlan.BatchID, "second_batch_id": plan.BatchID})
	previous := map[string]string{}
	for key, value := range map[string]string{"TRANSFER_CONSOLE_URL": "http://" + consoleAddress, "TRANSFER_CONSOLE_DENIED_URL": "http://" + deniedAddress, "TRANSFER_CONSOLE_OUTPUT": output, "TRANSFER_CONSOLE_TOKEN_FILE": tokenFile, "TRANSFER_CONSOLE_FIXTURE_FILE": filepath.Join(f.root, "browser-fixture.json")} {
		previous[key] = os.Getenv(key)
		must(t, os.Setenv(key, value))
	}
	browser := f.start("round3-browser", node, "--preserve-symlinks", "--preserve-symlinks-main", script)
	for key, value := range previous {
		must(t, os.Setenv(key, value))
	}
	t.Cleanup(func() {
		select {
		case <-browser.done:
			return
		default:
		}
		_ = os.WriteFile(filepath.Join(output, "browser-stop.request"), []byte("fixture cleanup\n"), 0600)
		select {
		case <-browser.done:
		case <-time.After(3 * time.Second):
			browser.stop()
		}
	})
	waitSignal := func(name string, seconds int) {
		eventually(t, seconds, name, func() bool {
			select {
			case <-browser.done:
				t.Fatalf("browser ended before %s; see %s", name, f.root)
			default:
			}
			_, e := os.Stat(filepath.Join(output, name))
			return e == nil
		})
	}
	waitSignal("second-verified.request", 80)
	f.wait(owner, 10, true)
	secondReceipt, err := batch.Verify(state, destination, secret, k.security)
	must(t, err)
	if secondReceipt.ReceiverAttestation == nil {
		t.Fatal("second version lacks independent Receiver attestation")
	}
	secondOnDisk, err := os.ReadFile(filepath.Join(destination, "versioned.bin"))
	must(t, err)
	if !bytes.Equal(secondOnDisk, secondBytes) {
		t.Fatal("second committed version content differs")
	}
	f.write(filepath.Join(output, "second-verified.ready"), []byte("independent attestation and disk bytes verified\n"))
	waitSignal("agent-stop.request", 100)
	agent.stop()
	f.write(filepath.Join(output, "agent-stop.ready"), []byte("owned Agent stopped\n"))
	f.wait(browser, 35, true)
	restored, err := os.ReadFile(filepath.Join(destination, "versioned.bin"))
	must(t, err)
	if !bytes.Equal(restored, firstBytes) {
		t.Fatal("browser rollback did not atomically restore first verified version bytes")
	}
	flushTaskCallbacks(t, nc)
	actualTasks := assignments()
	for i := range actualTasks {
		if actualTasks[i].FileID == plan.Entries[0].FileID && actualTasks[i].SessionID == plan.Entries[0].SessionID {
			actualTasks[i].TaskID = plan.Entries[0].TaskID
		}
	}
	var browserEvidence struct {
		Decisions []struct {
			TaskID     string `json:"task_id"`
			ChunkIndex int    `json:"chunk_index"`
			Attempt    int    `json:"attempt"`
			AgentID    string `json:"selected_agent"`
			Outcome    string `json:"outcome"`
		} `json:"decisions"`
	}
	savedBrowser, err := os.ReadFile(filepath.Join(output, "round3-browser-result.json"))
	must(t, err)
	must(t, json.Unmarshal(savedBrowser, &browserEvidence))
	matched := 0
	for _, d := range browserEvidence.Decisions {
		if d.Outcome != "published" {
			continue
		}
		found := false
		for _, a := range actualTasks {
			if d.TaskID == a.TaskID && d.ChunkIndex == a.Index && d.Attempt == a.Attempt && d.AgentID == a.AgentID {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("browser decision lacks a corresponding observed actual assignment")
		}
		matched++
	}
	if matched == 0 {
		t.Fatal("browser never captured an actual publication-time decision")
	}
	f.json("actual-assignments.json", actualTasks)
	f.json("result.json", map[string]any{"passed": true, "two_independently_verified_transfer_versions": true, "browser_rollback_restored_first_hash": true, "decision_events_correlated_with_real_assignments": true, "preflight_real_routes_acl_denial_and_agent_absence": true, "comparison_three_real_secure_modes_and_exports": true, "adaptive_representation_measurements_visible": true, "performance_conclusion": "none; historical 128-block deadline remains unresolved"})
}

func roundThreeCaptureTasks(t *testing.T, endpoint string) (*nats.Conn, func() []roundThreeAssignment) {
	nc, e := nats.Connect(endpoint)
	must(t, e)
	t.Cleanup(nc.Close)
	var mu sync.Mutex
	var values []roundThreeAssignment
	callback := func(m *nats.Msg) {
		if m.Subject == taskack.Subject {
			return
		}
		var kind struct {
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(m.Data, &kind)
		if kind.Kind == "preflight-request-v1" {
			return
		}
		var task protocol.ChunkTask
		if json.Unmarshal(m.Data, &task) != nil || task.FileID == "" || task.SessionID == "" || task.Attempt <= 0 || task.Chunk.Nonce == "" {
			t.Errorf("invalid real assignment on %q", m.Subject)
			return
		}
		mu.Lock()
		values = append(values, roundThreeAssignment{AgentID: task.AgentHint, FileID: task.FileID, SessionID: task.SessionID, Index: task.Chunk.Index, Attempt: task.Attempt})
		mu.Unlock()
	}
	for _, s := range []string{protocol.SubjectChunkTasks, protocol.SubjectChunkTasks + ".*"} {
		_, e = nc.Subscribe(s, callback)
		must(t, e)
	}
	must(t, nc.Flush())
	return nc, func() []roundThreeAssignment {
		mu.Lock()
		defer mu.Unlock()
		return append([]roundThreeAssignment(nil), values...)
	}
}

func roundThreeNATSExecutable(t *testing.T) string {
	p := os.Getenv("TRANSFER_SMOKE_NATS")
	if p != "" {
		return p
	}
	p, e := exec.LookPath("nats-server")
	must(t, e)
	return p
}
func roundThreeDeniedNATS(f *fixture) (string, string) {
	address := freeAddress(f.t)
	_, port, e := net.SplitHostPort(address)
	must(f.t, e)
	password := base64.RawURLEncoding.EncodeToString(randomBytes(f.t, 24))
	config := filepath.Join(f.private, "denied-nats.conf")
	// The connection succeeds, while actual transfer heartbeat/result/control
	// subscriptions are denied by a real broker permission rule.
	f.write(config, []byte(fmt.Sprintf("host: 127.0.0.1\nport: %s\nauthorization { users: [{ user: \"preflight-denied\", password: %q, permissions: { publish: { allow: [\"_INBOX.>\"] }, subscribe: { allow: [\"_INBOX.>\"] } } }] }\n", port, password)))
	f.start("nats-denied-acl", roundThreeNATSExecutable(f.t), "-c", config)
	waitTCP(f.t, address)
	return "nats://" + address, password
}
