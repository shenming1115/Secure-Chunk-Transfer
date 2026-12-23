// Package lifecycleintegration contains opt-in, short localhost process checks.
package lifecycleintegration

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/nats-io/nats.go"
)

type child struct {
	cmd  *exec.Cmd
	done chan struct{}
	err  error
}

type fixture struct {
	t       *testing.T
	root    string
	private string
	bin     string
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, name string) *fixture {
	t.Helper()
	if os.Getenv("TRANSFER_LIFECYCLE_SMOKE") != "1" {
		t.Skip("set TRANSFER_LIFECYCLE_SMOKE=1 and provide TRANSFER_SMOKE_BIN/TRANSFER_SMOKE_OUTPUT")
	}
	bin := os.Getenv("TRANSFER_SMOKE_BIN")
	out := os.Getenv("TRANSFER_SMOKE_OUTPUT")
	if bin == "" || out == "" {
		t.Fatal("smoke binary and output directories must be explicit")
	}
	must(t, os.MkdirAll(out, 0o700))
	root, err := os.MkdirTemp(out, name+"-")
	must(t, err)
	private := filepath.Join(root, "private")
	must(t, os.Mkdir(private, 0o700))
	t.Logf("new localhost evidence directory: %s", root)
	return &fixture{t: t, root: root, private: private, bin: bin}
}

func (f *fixture) exe(name string) string {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(f.bin, name)
	_, err := os.Stat(path)
	must(f.t, err)
	return path
}

func (f *fixture) write(path string, data []byte) {
	f.t.Helper()
	must(f.t, os.WriteFile(path, data, 0o600))
}

func (f *fixture) json(name string, value any) {
	f.t.Helper()
	b, err := json.MarshalIndent(value, "", "  ")
	must(f.t, err)
	f.write(filepath.Join(f.root, name), append(b, '\n'))
}

func (f *fixture) start(name, exe string, args ...string) *child {
	f.t.Helper()
	log, err := os.OpenFile(filepath.Join(f.root, name+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	must(f.t, err)
	cmd := exec.Command(exe, args...)
	cmd.Dir = f.root
	cmd.Stdout, cmd.Stderr = log, log
	must(f.t, cmd.Start())
	c := &child{cmd: cmd, done: make(chan struct{})}
	go func() {
		c.err = cmd.Wait()
		_ = log.Close()
		close(c.done)
	}()
	f.t.Cleanup(c.stop)
	return c
}

func (c *child) stop() {
	select {
	case <-c.done:
		return
	default:
		_ = c.cmd.Process.Kill()
		<-c.done
	}
}

func (f *fixture) wait(c *child, seconds int, success bool) {
	f.t.Helper()
	select {
	case <-c.done:
		if success && c.err != nil {
			f.t.Fatalf("process failed (logs in %s): %v", f.root, c.err)
		}
		if !success && c.err == nil {
			f.t.Fatalf("unsafe operation unexpectedly succeeded (logs in %s)", f.root)
		}
	case <-time.After(time.Duration(seconds) * time.Second):
		c.stop()
		f.t.Fatalf("process deadline (logs in %s)", f.root)
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	address := l.Addr().String()
	must(t, l.Close())
	return address
}

func eventually(t *testing.T, seconds int, description string, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(time.Duration(seconds) * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("deadline waiting for %s", description)
}

func waitTCP(t *testing.T, address string) {
	t.Helper()
	eventually(t, 10, "listener "+address, func() bool {
		conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return true
		}
		return false
	})
}

func (f *fixture) nats() string {
	f.t.Helper()
	path := os.Getenv("TRANSFER_SMOKE_NATS")
	if path == "" {
		var err error
		path, err = exec.LookPath("nats-server")
		must(f.t, err)
	}
	address := freeAddress(f.t)
	_, port, err := net.SplitHostPort(address)
	must(f.t, err)
	f.start("nats", path, "-a", "127.0.0.1", "-p", port)
	waitTCP(f.t, address)
	return "nats://" + address
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	must(t, err)
	return b
}

func (f *fixture) secret() ([]byte, string) {
	secret := []byte(base64.RawStdEncoding.EncodeToString(randomBytes(f.t, 32)))
	path := filepath.Join(f.private, "transfer.key")
	f.write(path, secret)
	return secret, path
}

func (f *fixture) heartbeatRing(agentID, secretFile string) string {
	path := filepath.Join(f.private, "heartbeat-ring.json")
	data, err := json.Marshal(map[string]string{agentID: secretFile})
	must(f.t, err)
	f.write(path, data)
	return path
}

func (f *fixture) receiverKeys() (string, string) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	must(f.t, err)
	now := time.Now().UTC().Add(-time.Minute)
	public := keyenvelope.PublicKeyRecord{KeyID: "receiver-smoke-key", ReceiverID: "receiver-smoke", PublicKey: base64.RawStdEncoding.EncodeToString(key.PublicKey().Bytes()), ActivatedAt: now, ExpiresAt: now.Add(time.Hour), Status: keyenvelope.KeyActive}
	pubFile := keyenvelope.PublicFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PublicKeyRecord{public}}
	privFile := keyenvelope.PrivateFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: public, PrivateKey: base64.RawStdEncoding.EncodeToString(key.Bytes())}}}
	pubJSON, err := json.Marshal(pubFile)
	must(f.t, err)
	privJSON, err := json.Marshal(privFile)
	must(f.t, err)
	pubPath, privPath := filepath.Join(f.root, "receiver-public.json"), filepath.Join(f.private, "receiver-private.json")
	f.write(pubPath, pubJSON)
	f.write(privPath, privJSON)
	return pubPath, privPath
}

func getStatus(url, session string) (receiver.SessionStatus, error) {
	var status receiver.SessionStatus
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get(url + "/status?session_id=" + session)
	if err != nil {
		return status, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return status, fmt.Errorf("status HTTP %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&status)
	return status, err
}

type taskRecord struct {
	FileID    string `json:"file_id"`
	SessionID string `json:"session_id"`
	Index     int    `json:"index"`
	Attempt   int    `json:"attempt"`
}

func captureTasks(t *testing.T, url string) (*nats.Conn, func() []taskRecord) {
	t.Helper()
	nc, err := nats.Connect(url)
	must(t, err)
	t.Cleanup(nc.Close)
	var mu sync.Mutex
	var records []taskRecord
	callback := func(msg *nats.Msg) {
		if msg.Subject == taskack.Subject {
			return
		}
		var task protocol.ChunkTask
		if err := json.Unmarshal(msg.Data, &task); err != nil || task.FileID == "" || task.SessionID == "" || task.Attempt <= 0 || task.Chunk.Nonce == "" {
			t.Errorf("invalid typed chunk task on subject %q", msg.Subject)
			return
		} else {
			mu.Lock()
			records = append(records, taskRecord{FileID: task.FileID, SessionID: task.SessionID, Index: task.Chunk.Index, Attempt: task.Attempt})
			mu.Unlock()
		}
	}
	_, err = nc.Subscribe(protocol.SubjectChunkTasks, callback)
	must(t, err)
	_, err = nc.Subscribe(protocol.SubjectChunkTasks+".*", callback)
	must(t, err)
	must(t, nc.Flush())
	return nc, func() []taskRecord {
		mu.Lock()
		defer mu.Unlock()
		return append([]taskRecord(nil), records...)
	}
}

func flushTaskCallbacks(t *testing.T, nc *nats.Conn) {
	t.Helper()
	must(t, nc.FlushTimeout(time.Second))
	done := make(chan struct{})
	must(t, nc.Barrier(func() { close(done) }))
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("NATS observer callback deadline")
	}
}

func TestShortDualEndpointRestart(t *testing.T) {
	f := newFixture(t, "dual-restart")
	secret, secretFile := f.secret()
	pub, priv := f.receiverKeys()
	wrapFile := filepath.Join(f.private, "resume-wrap.key")
	f.write(wrapFile, []byte(base64.RawStdEncoding.EncodeToString(randomBytes(t, 32))))
	payload := bytes.Repeat([]byte("durable-envelope-transfer\x00"), 22000)
	source, output := filepath.Join(f.root, "source.bin"), filepath.Join(f.root, "received.bin")
	f.write(source, payload)
	manifestPath, statePath := filepath.Join(f.root, "manifest.json"), filepath.Join(f.private, "sender-resume.json")
	senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
	senderURL, receiverURL := "http://"+senderAddress, "http://"+receiverAddress
	senderArgs := []string{"-file", source, "-listen", senderAddress, "-secret-file", secretFile, "-chunk-size", "65536", "-receiver-public-keyring", pub, "-receiver-id", "receiver-smoke", "-receiver-key-id", "receiver-smoke-key", "-manifest-out", manifestPath, "-resume-state", statePath, "-resume-wrap-key-file", wrapFile}
	sender1 := f.start("sender-before", f.exe("sender"), senderArgs...)
	waitTCP(t, senderAddress)
	m, err := manifest.Load(manifestPath)
	must(t, err)
	identityBefore := manifest.IdentityDigest(m)
	if m.KeyEnvelope == nil || m.TotalChunks < 5 {
		t.Fatal("fixture needs an envelope and several chunks")
	}
	receiverArgs := []string{"-out", output, "-manifest", manifestPath, "-secret-file", secretFile, "-listen", receiverAddress, "-receiver-id", "receiver-smoke", "-receiver-private-keyring", priv, "-require-key-envelope"}
	receiver1 := f.start("receiver-before", f.exe("receiver"), receiverArgs...)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	heartbeatPath := f.heartbeatRing("agent-smoke", secretFile)
	agentArgs := []string{"-id", "agent-smoke", "-nats", natsURL, "-workers", "1", "-heartbeat-key-file", secretFile, "-slow", "200ms"}
	agent1 := f.start("agent-before", f.exe("agent"), agentArgs...)
	checkpoint := filepath.Join(f.root, "checkpoint.json")
	coordinatorArgs := []string{"-manifest", manifestPath, "-sender", senderURL, "-receiver", receiverURL, "-nats", natsURL, "-secret-file", secretFile, "-checkpoint", checkpoint, "-tick", "25ms", "-timeout", "4s", "-max-attempts", "5", "-heartbeat-keyring", heartbeatPath, "-require-authenticated-heartbeats"}
	coordinator1 := f.start("coordinator-before", f.exe("coordinator"), append(coordinatorArgs, "-event-log", filepath.Join(f.root, "events-before.jsonl"))...)
	eventually(t, 15, "partial verified progress", func() bool {
		status, err := getStatus(receiverURL, m.SessionID)
		return err == nil && status.CompletedChunks >= 2 && status.CompletedChunks < m.TotalChunks
	})
	// Stop the producer and worker first so the preserved set is stable.
	coordinator1.stop()
	agent1.stop()
	before, err := getStatus(receiverURL, m.SessionID)
	must(t, err)
	if before.FinalFileVerified || len(before.VerifiedChunks) < 2 {
		t.Fatal("fixture did not stop during a partial transfer")
	}
	if !transfercrypto.VerifyStatusSignature(secret, before.AuthFields(), before.Signature) {
		t.Fatal("partial status signature is invalid")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatalf("final path visible before verification: %v", err)
	}
	f.json("status-before.json", before)
	sender1.stop()
	receiver1.stop()
	// Inject one corrupt byte only in this run's staging fixture. Choose a chunk
	// which the old authenticated checkpoint considers completed, so recovery
	// must discard that stale completion when the Receiver no longer verifies it.
	saved, err := scheduler.LoadCheckpointWithMetadata(checkpoint, m.FileID, m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: identityBefore, AuthKey: secret})
	must(t, err)
	corruptIndex, priorAttempt := -1, 0
	for _, index := range before.VerifiedChunks {
		if chunk := saved.Chunks[index]; chunk != nil && chunk.State == scheduler.StateCompleted {
			corruptIndex, priorAttempt = index, chunk.Attempt
			break
		}
	}
	if corruptIndex < 0 {
		t.Fatal("fixture needs a checkpoint-completed chunk to corrupt")
	}
	offset := m.Chunks[corruptIndex].Offset
	staged, err := os.OpenFile(output+".partial", os.O_RDWR, 0)
	must(t, err)
	_, err = staged.WriteAt([]byte{payload[offset] ^ 0xff}, offset)
	if err == nil {
		err = staged.Sync()
	}
	closeErr := staged.Close()
	must(t, err)
	must(t, closeErr)
	f.json("fixture-corruption.json", map[string]any{"chunk_index": corruptIndex, "offset": offset, "changed_bytes": 1, "checkpoint_attempt": priorAttempt})
	// Both endpoints now start from their durable state, with fresh processes.
	sender2 := f.start("sender-after", f.exe("sender"), senderArgs...)
	waitTCP(t, senderAddress)
	mAfter, err := manifest.Load(manifestPath)
	must(t, err)
	if mAfter.SessionID != m.SessionID || manifest.IdentityDigest(mAfter) != identityBefore {
		t.Fatal("Sender restart changed manifest/session identity")
	}
	f.start("receiver-after", f.exe("receiver"), receiverArgs...)
	waitTCP(t, receiverAddress)
	restored, err := getStatus(receiverURL, m.SessionID)
	must(t, err)
	if restored.CompletedChunks != before.CompletedChunks-1 || !transfercrypto.VerifyStatusSignature(secret, restored.AuthFields(), restored.Signature) {
		t.Fatal("Receiver restart did not preserve valid progress and discard the fixture-corrupt range")
	}
	for _, index := range restored.VerifiedChunks {
		if index == corruptIndex {
			t.Fatal("Receiver restart retained the fixture-corrupt chunk")
		}
	}
	f.json("status-restored.json", restored)
	nc, tasks := captureTasks(t, natsURL)
	f.start("agent-after", f.exe("agent"), agentArgs...)
	coordinator2 := f.start("coordinator-after", f.exe("coordinator"), append(coordinatorArgs, "-resume", "-event-log", filepath.Join(f.root, "events-after.jsonl"))...)
	f.wait(coordinator2, 25, true)
	final, err := getStatus(receiverURL, m.SessionID)
	must(t, err)
	if !final.FinalFileVerified || final.CompletedChunks != m.TotalChunks || !transfercrypto.VerifyStatusSignature(secret, final.AuthFields(), final.Signature) {
		t.Fatal("final authenticated completion gate failed")
	}
	got, err := os.ReadFile(output)
	must(t, err)
	if !bytes.Equal(got, payload) {
		t.Fatal("restarted output differs from source")
	}
	known := make(map[int]bool)
	for _, index := range restored.VerifiedChunks {
		known[index] = true
	}
	flushTaskCallbacks(t, nc)
	resumedTasks := tasks()
	if len(resumedTasks) == 0 {
		t.Fatal("no remaining-work assignments observed")
	}
	corruptReassignments := 0
	for _, task := range resumedTasks {
		if task.FileID != m.FileID || task.SessionID != m.SessionID || task.Index < 0 || task.Index >= m.TotalChunks || known[task.Index] {
			t.Fatalf("restart reassigned a verified chunk or changed session: %+v", task)
		}
		if task.Index == corruptIndex {
			corruptReassignments++
			if task.Attempt <= priorAttempt {
				t.Fatal("corrupt range retransmission reused a prior attempt ID")
			}
		}
	}
	if corruptReassignments == 0 {
		t.Fatal("checkpoint-completed fixture-corrupt chunk was not retransmitted")
	}
	f.json("resumed-assignments.json", resumedTasks)
	f.json("status-final.json", final)
	sender2.stop()
	f.write(source, bytes.Repeat([]byte("x"), len(payload)))
	changedSource := f.start("sender-changed-source", f.exe("sender"), senderArgs...)
	f.wait(changedSource, 5, false)
	rejection, err := os.ReadFile(filepath.Join(f.root, "sender-changed-source.log"))
	must(t, err)
	if !strings.Contains(string(rejection), "source contents changed") {
		t.Fatalf("changed source failed for an unrelated reason (logs in %s)", f.root)
	}
	f.json("result.json", map[string]any{"passed": true, "manifest_identity_preserved": true, "session_id": m.SessionID, "verified_chunks_before_fixture_corruption": before.CompletedChunks, "restored_valid_chunks": restored.CompletedChunks, "fixture_corrupt_chunk_reassignments": corruptReassignments, "corrupt_chunk_attempt_increased": true, "resumed_assignments": len(resumedTasks), "verified_chunk_reassignments": 0, "changed_source_rejected": true, "sha256": fmt.Sprintf("%x", sha256.Sum256(got))})
}

func TestShortBatchPriorityAndReceipt(t *testing.T) {
	f := newFixture(t, "batch-qos")
	secret, secretFile := f.secret()
	sourceRoot, destinationRoot, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
	must(t, os.MkdirAll(filepath.Join(sourceRoot, "nested"), 0o700))
	must(t, os.Mkdir(destinationRoot, 0o700))
	files := map[string][]byte{"background.bin": bytes.Repeat([]byte("b"), 128<<10), "normal.bin": bytes.Repeat([]byte("n"), 128<<10), "nested/urgent.bin": bytes.Repeat([]byte("u"), 512<<10)}
	for name, data := range files {
		f.write(filepath.Join(sourceRoot, filepath.FromSlash(name)), data)
	}
	config := filepath.Join(f.root, "task-config.json")
	f.json("task-config.json", map[string]any{"background.bin": map[string]any{"priority": "background", "weight": 2, "max_inflight": 1}, "normal.bin": map[string]any{"priority": "normal", "weight": 1, "max_inflight": 1}, "nested/urgent.bin": map[string]any{"priority": "urgent", "weight": 2, "max_inflight": 1}})
	batchExe := f.exe("transfer-batch")
	prepareArgs := []string{"prepare", "--source-root", sourceRoot, "--state", state, "--secret-file", secretFile, "--chunk-size", "32768", "--task-config", config, "."}
	f.wait(f.start("prepare", batchExe, prepareArgs...), 10, true)
	// A new plan cannot select a traversal path outside the explicit source root.
	badState := filepath.Join(f.root, "bad-state")
	f.write(filepath.Join(f.root, "outside.bin"), []byte("existing out-of-root file"))
	f.wait(f.start("prepare-unsafe-path", batchExe, "prepare", "--source-root", sourceRoot, "--state", badState, "--secret-file", secretFile, "../outside.bin"), 5, false)
	rejection, err := os.ReadFile(filepath.Join(f.root, "prepare-unsafe-path.log"))
	must(t, err)
	if !strings.Contains(string(rejection), "relative path") && !strings.Contains(string(rejection), "escapes root") {
		t.Fatalf("traversal selection failed for an unrelated reason (logs in %s)", f.root)
	}
	senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
	f.start("batch-sender", batchExe, "serve-sender", "--source-root", sourceRoot, "--state", state, "--secret-file", secretFile, "--listen", senderAddress)
	f.start("batch-receiver", batchExe, "serve-receiver", "--dest-root", destinationRoot, "--state", state, "--secret-file", secretFile, "--listen", receiverAddress, "--conflict", "fail")
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	nc, tasks := captureTasks(t, natsURL)
	heartbeatPath := f.heartbeatRing("batch-agent", secretFile)
	f.start("batch-agent", f.exe("agent"), "-id", "batch-agent", "-nats", natsURL, "-workers", "1", "-slow", "40ms", "-heartbeat-key-file", secretFile)
	run := f.start("batch-run", batchExe, "run", "--state", state, "--secret-file", secretFile, "--sender", "http://"+senderAddress, "--receiver", "http://"+receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--tick", "25ms", "--timeout", "4s", "--run-timeout", "25s", "--heartbeat-keyring", heartbeatPath, "--require-authenticated-heartbeats")
	f.wait(run, 30, true)
	f.wait(f.start("batch-verify", batchExe, "verify", "--state", state, "--dest-root", destinationRoot, "--secret-file", secretFile), 10, true)
	for name, expected := range files {
		got, err := os.ReadFile(filepath.Join(destinationRoot, filepath.FromSlash(name)))
		must(t, err)
		if !bytes.Equal(got, expected) {
			t.Fatalf("batch destination differs: %s", name)
		}
	}
	// Bind observed scheduling to the authenticated per-file manifests.
	plan, err := batch.Load(state, secret)
	must(t, err)
	pathsByFile := make(map[string]string)
	for _, entry := range plan.Entries {
		pathsByFile[entry.FileID] = entry.RelativePath
	}
	flushTaskCallbacks(t, nc)
	observed := tasks()
	if len(observed) == 0 {
		t.Fatal("no batch assignments observed")
	}
	if pathsByFile[observed[0].FileID] != "nested/urgent.bin" {
		t.Fatalf("first ready assignment was not urgent: %+v", observed[0])
	}
	urgentBeforeBackground, sawBackground := 0, false
	for _, task := range observed {
		path := pathsByFile[task.FileID]
		if path == "" {
			t.Fatalf("assignment did not match authenticated batch: %+v", task)
		}
		if path == "background.bin" {
			sawBackground = true
			break
		}
		if path == "nested/urgent.bin" {
			urgentBeforeBackground++
		}
	}
	if !sawBackground || urgentBeforeBackground > 8 {
		t.Fatalf("background progress exceeded two urgent bursts: urgent=%d background=%t", urgentBeforeBackground, sawBackground)
	}
	f.json("assignments.json", observed)
	// verify has authenticated the all-files receipt and rehashed the destination.
	receipt, err := os.ReadFile(filepath.Join(state, "receipt.json"))
	must(t, err)
	f.write(filepath.Join(f.root, "completion-receipt.json"), receipt)
	f.json("result.json", map[string]any{"passed": true, "files": len(files), "observed_assignments": len(observed), "urgent_assigned_first": true, "urgent_assignments_before_background": urgentBeforeBackground, "all_destination_hashes_match": true, "completion_receipt_verified": true, "unsafe_path_rejected": true})
}

func TestShortBatchResume(t *testing.T) {
	f := newFixture(t, "batch-resume")
	secret, secretFile := f.secret()
	sourceRoot, destinationRoot, state := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination"), filepath.Join(f.root, "state")
	must(t, os.Mkdir(sourceRoot, 0o700))
	must(t, os.Mkdir(destinationRoot, 0o700))
	files := map[string][]byte{"large.bin": bytes.Repeat([]byte("l"), 512<<10), "urgent.bin": bytes.Repeat([]byte("u"), 64<<10)}
	for name, data := range files {
		f.write(filepath.Join(sourceRoot, name), data)
	}
	f.json("task-config.json", map[string]any{"urgent.bin": map[string]any{"priority": "urgent", "weight": 1, "max_inflight": 1}})
	batchExe := f.exe("transfer-batch")
	f.wait(f.start("prepare", batchExe, "prepare", "--source-root", sourceRoot, "--state", state, "--secret-file", secretFile, "--chunk-size", "32768", "--priority", "background", "--task-config", filepath.Join(f.root, "task-config.json"), "."), 10, true)
	plan, err := batch.Load(state, secret)
	must(t, err)
	planDigest := plan.Digest()
	senderAddress, receiverAddress := freeAddress(t), freeAddress(t)
	senderArgs := []string{"serve-sender", "--source-root", sourceRoot, "--state", state, "--secret-file", secretFile, "--listen", senderAddress}
	receiverArgs := []string{"serve-receiver", "--dest-root", destinationRoot, "--state", state, "--secret-file", secretFile, "--listen", receiverAddress, "--conflict", "fail"}
	sender1 := f.start("sender-before", batchExe, senderArgs...)
	receiver1 := f.start("receiver-before", batchExe, receiverArgs...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	heartbeatPath := f.heartbeatRing("batch-resume-agent", secretFile)
	agentArgs := []string{"-id", "batch-resume-agent", "-nats", natsURL, "-workers", "1", "-slow", "100ms", "-heartbeat-key-file", secretFile}
	agent1 := f.start("agent-before", f.exe("agent"), agentArgs...)
	runArgs := []string{"run", "--state", state, "--secret-file", secretFile, "--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--tick", "25ms", "--timeout", "4s", "--run-timeout", "25s", "--heartbeat-keyring", heartbeatPath, "--require-authenticated-heartbeats"}
	run1 := f.start("run-before", batchExe, runArgs...)
	statusFor := func(entry batch.Entry) (receiver.SessionStatus, error) {
		return getStatus("http://"+receiverAddress+"/files/"+entry.TaskID, entry.SessionID)
	}
	eventually(t, 15, "completed small file and partial large file", func() bool {
		smallDone, largePartial := false, false
		for _, entry := range plan.Entries {
			status, err := statusFor(entry)
			if err != nil {
				return false
			}
			if entry.RelativePath == "urgent.bin" {
				smallDone = status.FinalFileVerified
			} else {
				largePartial = status.CompletedChunks >= 2 && status.CompletedChunks < status.TotalChunks
			}
		}
		return smallDone && largePartial
	})
	run1.stop()
	agent1.stop()
	before := make(map[string]receiver.SessionStatus)
	known := make(map[string]map[int]bool)
	entryByFile := make(map[string]batch.Entry)
	completedFiles := make(map[string]bool)
	for _, entry := range plan.Entries {
		status, err := statusFor(entry)
		must(t, err)
		if status.SessionID != entry.SessionID || status.ManifestDigest != entry.ManifestDigest || !transfercrypto.VerifyStatusSignature(secret, status.AuthFields(), status.Signature) {
			t.Fatal("partial batch Receiver status signature is invalid")
		}
		entryByFile[entry.FileID] = entry
		completedFiles[entry.FileID] = status.FinalFileVerified
		before[entry.RelativePath] = status
		known[entry.FileID] = make(map[int]bool)
		for _, index := range status.VerifiedChunks {
			known[entry.FileID][index] = true
		}
	}
	f.json("status-before.json", before)
	sender1.stop()
	receiver1.stop()
	f.start("sender-after", batchExe, senderArgs...)
	f.start("receiver-after", batchExe, receiverArgs...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	for _, entry := range plan.Entries {
		status, err := statusFor(entry)
		must(t, err)
		if status.CompletedChunks != before[entry.RelativePath].CompletedChunks || !transfercrypto.VerifyStatusSignature(secret, status.AuthFields(), status.Signature) {
			t.Fatalf("batch recovery lost progress: %s", entry.RelativePath)
		}
	}
	restoredPlan, err := batch.Load(state, secret)
	must(t, err)
	if restoredPlan.Digest() != planDigest {
		t.Fatal("batch restart changed authenticated plan identity")
	}
	nc, tasks := captureTasks(t, natsURL)
	f.start("agent-after", f.exe("agent"), agentArgs...)
	f.wait(f.start("run-after", batchExe, append(runArgs, "--resume")...), 30, true)
	flushTaskCallbacks(t, nc)
	resumed := tasks()
	if len(resumed) == 0 {
		t.Fatal("batch resume did not publish remaining work")
	}
	for _, task := range resumed {
		entry, exists := entryByFile[task.FileID]
		if !exists || task.SessionID != entry.SessionID || task.Index < 0 || task.Index >= before[entry.RelativePath].TotalChunks || completedFiles[task.FileID] || known[task.FileID][task.Index] {
			t.Fatalf("batch resume published unknown or already verified work: %+v", task)
		}
	}
	f.json("resumed-assignments.json", resumed)
	f.wait(f.start("verify-after", batchExe, "verify", "--state", state, "--dest-root", destinationRoot, "--secret-file", secretFile), 10, true)
	for name, expected := range files {
		got, err := os.ReadFile(filepath.Join(destinationRoot, name))
		must(t, err)
		if !bytes.Equal(expected, got) {
			t.Fatalf("batch resumed output differs: %s", name)
		}
	}
	// A completed batch can be resumed again without transmitting any file.
	f.wait(f.start("run-idempotent", batchExe, append(runArgs, "--resume")...), 10, true)
	flushTaskCallbacks(t, nc)
	if len(tasks()) != len(resumed) {
		t.Fatal("completed batch resume published new assignments")
	}
	f.wait(f.start("verify-idempotent", batchExe, "verify", "--state", state, "--dest-root", destinationRoot, "--secret-file", secretFile), 10, true)
	f.json("result.json", map[string]any{"passed": true, "plan_identity_preserved": true, "completed_file_reassignments": 0, "verified_chunk_reassignments": 0, "resumed_assignments": len(resumed), "completed_resume_assignments": 0, "completion_receipt_verified": true, "all_destination_hashes_match": true})
}

func TestShortSenderSharedBytePacing(t *testing.T) {
	f := newFixture(t, "sender-rate")
	payload := bytes.Repeat([]byte("p"), 128<<10)
	source := filepath.Join(f.root, "source.bin")
	f.write(source, payload)
	address := freeAddress(t)
	f.start("sender", f.exe("sender"), "-file", source, "-listen", address, "-rate-bytes-per-second", "262144", "-rate-burst-bytes", "4096")
	waitTCP(t, address)
	client := &http.Client{Timeout: 5 * time.Second}
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	started := time.Now()
	for _, offset := range []int{0, 65536} {
		wg.Add(1)
		go func(offset int) {
			defer wg.Done()
			response, err := client.Get(fmt.Sprintf("http://%s/chunk?offset=%d&size=65536", address, offset))
			if err != nil {
				errors <- err
				return
			}
			defer response.Body.Close()
			got, err := io.ReadAll(response.Body)
			if err != nil {
				errors <- err
				return
			}
			if response.StatusCode != http.StatusOK || !bytes.Equal(got, payload[offset:offset+65536]) {
				errors <- fmt.Errorf("paced HTTP response differs: HTTP %d bytes=%d", response.StatusCode, len(got))
			}
		}(offset)
	}
	wg.Wait()
	elapsed := time.Since(started)
	close(errors)
	for err := range errors {
		must(t, err)
	}
	// 128 KiB minus the 4 KiB burst needs 0.484 seconds at 256 KiB/s.
	// Permit clock/scheduling tolerance while distinguishing a per-request cap.
	if elapsed < 380*time.Millisecond {
		t.Fatalf("parallel HTTP fetches bypassed process byte cap: %s", elapsed)
	}
	f.json("result.json", map[string]any{"passed": true, "parallel_requests": 2, "bytes": len(payload), "rate_bytes_per_second": 262144, "burst_bytes": 4096, "elapsed_ms": elapsed.Milliseconds(), "payloads_match": true})
}
