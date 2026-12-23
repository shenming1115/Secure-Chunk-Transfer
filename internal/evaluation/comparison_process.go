package evaluation

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

type comparisonProcess struct {
	cmd      *exec.Cmd
	log      *os.File
	done     chan error
	finished bool
}

func startComparisonProcess(ctx context.Context, path, dir, label string, args []string) (*comparisonProcess, error) {
	log, err := os.OpenFile(filepath.Join(dir, label+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	configureComparisonProcess(cmd)
	cmd.Dir = dir
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		log.Close()
		return nil, err
	}
	p := &comparisonProcess{cmd: cmd, log: log, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	return p, nil
}
func (p *comparisonProcess) wait() error {
	err := <-p.done
	p.finished = true
	_ = p.log.Close()
	return err
}
func (p *comparisonProcess) close() {
	if !p.finished {
		_ = p.cmd.Process.Kill()
		_ = p.wait()
	}
}
func runComparisonCommand(ctx context.Context, path, dir, label string, args []string) error {
	p, err := startComparisonProcess(ctx, path, dir, label, args)
	if err != nil {
		return err
	}
	return p.wait()
}
func comparisonPort() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	address := listener.Addr().String()
	err = listener.Close()
	return address, err
}
func waitComparisonTCP(ctx context.Context, address string) error {
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
	for {
		conn, err := net.DialTimeout("tcp", address, 50*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (m *ComparisonManager) executeComparison(ctx context.Context, x comparisonExecution) (a ComparisonAttempt) {
	a = x.Attempt
	a.TotalChunks = int(x.Configuration.InputBytes / x.Configuration.ChunkBytes)
	a.Metrics = comparisonUnavailableMetrics("authenticated measurement unavailable")
	a.State = "failed"
	a.Reason = "setup_failed"
	a.Exposure = ComparisonExposure{Assessment: "not_applicable_no_security_campaign"}
	if x.Request.Scenario == "malicious" {
		a.Exposure.ExpectedMaliciousAgents = 1
		a.Exposure.Assessment = "insufficient_exposure"
	}
	defer func() {
		a.EndedAt = time.Now().UTC()
		duration := float64(a.EndedAt.Sub(a.StartedAt).Microseconds()) / 1000
		a.Metrics["wall_duration_ms"] = Metric{Applicability: "measured", Value: &duration, Unit: "ms", Derivation: "attempt start through process cleanup; includes startup"}
		if ctx.Err() != nil {
			a.State = "aborted"
			a.Reason = "cancelled"
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				a.State = "timed_out"
				a.Reason = "run_deadline"
			}
		}
	}()
	if err := storageutil.EnsurePrivateDirectory(x.Directory); err != nil {
		return a
	}
	before, err := m.comparisonFingerprints(x.Configuration)
	if err != nil || before.CodeSHA256 != x.Fingerprints.CodeSHA256 || comparisonJSONHash(before.Binaries) != comparisonJSONHash(x.Fingerprints.Binaries) || before.EnvironmentSHA256 != x.Fingerprints.EnvironmentSHA256 {
		a.Reason = "fingerprint_changed"
		return a
	}
	a.SourceSHA256, err = comparisonFileHash(filepath.Join(x.SourceRoot, "input.bin"))
	if err != nil || a.SourceSHA256 != x.Fingerprints.SourceSHA256 {
		a.Reason = "source_changed"
		return a
	}
	keys, err := comparisonKeys(filepath.Join(x.Directory, "keys"))
	if err != nil {
		return a
	}
	batchBinary, err := m.comparisonBinary("transfer-batch")
	if err != nil {
		return a
	}
	agentBinary, err := m.comparisonBinary("agent")
	if err != nil {
		return a
	}
	natsBinary, err := m.comparisonBinary("nats-server")
	if err != nil {
		return a
	}
	state, dest := filepath.Join(x.Directory, "state"), filepath.Join(x.Directory, "destination")
	common := comparisonCommonArgs(keys)
	prepare := append([]string{"prepare", "--state", state, "--source-root", x.SourceRoot, "--chunk-size", strconv.FormatInt(x.Configuration.ChunkBytes, 10), "--task-inflight", strconv.Itoa(x.Configuration.PerFileCeiling), "--manifest-version", "3", "--encrypt-chunks", "--require-key-envelope", "--require-agent-signatures", "--require-evidence-provenance-v2", "--require-capabilities", "--verification-mode", "merkle-root", "--coordinator-id", "comparison-coordinator", "--coordinator-key-id", "coordinator-key", "--receiver-id", "comparison-receiver", "--receiver-evidence-key-id", "receiver-key", "--receiver-envelope-key-id", "envelope-key", "--coordinator-signing-key-file", keys["comparison-coordinator"], "--sender-wrap-key-file", keys["wrap"]}, common...)
	if err = runComparisonCommand(ctx, batchBinary, x.Directory, "prepare", prepare); err != nil {
		a.Reason = "prepare_failed"
		return a
	}
	addresses := make([]string, 3)
	for i := range addresses {
		addresses[i], err = comparisonPort()
		if err != nil {
			return a
		}
	}
	_, natsPort, _ := net.SplitHostPort(addresses[0])
	natsURL := "nats://" + addresses[0]
	senderURL, receiverURL := "http://"+addresses[1], "http://"+addresses[2]
	var processes []*comparisonProcess
	defer func() {
		for i := len(processes) - 1; i >= 0; i-- {
			processes[i].close()
		}
	}()
	start := func(path, label string, args []string) error {
		p, e := startComparisonProcess(ctx, path, x.Directory, label, args)
		if e == nil {
			processes = append(processes, p)
		}
		return e
	}
	if err = start(natsBinary, "nats", []string{"-a", "127.0.0.1", "-p", natsPort}); err != nil {
		a.Reason = "broker_failed"
		return a
	}
	if err = waitComparisonTCP(ctx, addresses[0]); err != nil {
		return a
	}
	if err = start(batchBinary, "sender", append([]string{"serve-sender", "--state", state, "--source-root", x.SourceRoot, "--listen", addresses[1], "--sender-wrap-key-file", keys["wrap"]}, common...)); err != nil {
		a.Reason = "sender_failed"
		return a
	}
	if err = start(batchBinary, "receiver", append([]string{"serve-receiver", "--state", state, "--dest-root", dest, "--listen", addresses[2], "--receiver-private-keyring", keys["envelope-private"], "--receiver-evidence-private-key-file", keys["comparison-receiver"]}, common...)); err != nil {
		a.Reason = "receiver_failed"
		return a
	}
	for _, address := range addresses[1:] {
		if err = waitComparisonTCP(ctx, address); err != nil {
			return a
		}
	}
	for i, id := range []string{"comparison-agent-a", "comparison-agent-b"} {
		keyID := []string{"agent-a-key", "agent-b-key"}[i]
		args := []string{"--id", id, "--nats", natsURL, "--workers", strconv.Itoa(x.Configuration.WorkersPerAgent), "--seed", strconv.FormatInt(x.Attempt.Seed, 10), "--agent-key-file", keys[id], "--agent-key-id", keyID, "--evidence-provenance-v2", "--instance-lock-dir", filepath.Join(x.Directory, "locks"), "--slow", fmt.Sprintf("%dms", x.Configuration.HonestTaskDelayMS)}
		if i == 0 && x.Request.Scenario == "slow-honest" {
			args[len(args)-1] = "300ms"
		}
		if i == 0 && x.Request.Scenario == "malicious" {
			args = append(args, "--tamper-rate", "1")
		}
		if err = start(agentBinary, id, args); err != nil {
			a.Reason = "agent_failed"
			return a
		}
	}
	runArgs := append([]string{"run", "--state", state, "--nats", natsURL, "--sender", senderURL, "--receiver", receiverURL, "--max-inflight", strconv.Itoa(x.Configuration.ConcurrencyCeiling), "--min-inflight", strconv.Itoa(x.Configuration.NetworkMinimumWindow), "--network-feedback-interval", fmt.Sprintf("%dms", x.Configuration.NetworkFeedbackIntervalMS), "--network-feedback-cooldown", fmt.Sprintf("%dms", x.Configuration.NetworkFeedbackCooldownMS), "--network-feedback-warmup", strconv.Itoa(x.Configuration.NetworkWarmupSamples), "--timeout", fmt.Sprintf("%dms", x.Configuration.LeaseMS), "--tick", fmt.Sprintf("%dms", x.Configuration.TickMS), "--max-attempts", strconv.Itoa(x.Configuration.MaxAttempts), "--run-timeout", fmt.Sprintf("%dms", x.Configuration.RunDeadlineMS), "--selection-strategy", a.SelectionStrategy, "--adaptive-network=" + strconv.FormatBool(a.AdaptiveNetwork), "--coordinator-signing-key-file", keys["comparison-coordinator"]}, common...)
	runErr := runComparisonCommand(ctx, batchBinary, x.Directory, "runner", runArgs)
	secret, err := configutil.LoadSecret("", keys["secret"], "")
	if err != nil {
		return a
	}
	defer clear(secret)
	security := batch.SecurityOptions{}
	security.CoordinatorKeys, err = identity.Load(keys["coordinator-public"])
	if err != nil {
		return a
	}
	security.AgentKeys, err = identity.Load(keys["agents-public"])
	if err != nil {
		return a
	}
	security.ReceiverEvidenceKeys, err = identity.Load(keys["receiver-public"])
	if err != nil {
		return a
	}
	plan, err := batch.Load(state, secret, security)
	if err != nil {
		a.Reason = "plan_authentication_failed"
		return a
	}
	auditPath := filepath.Join(state, "events.jsonl")
	a.EvidenceSHA256, _ = comparisonFileHash(auditPath)
	file, err := storageutil.OpenShared(auditPath)
	if err == nil {
		analysis, e := metrics.AnalyzeJSONLWithAuditKey(file, nil, secret)
		_ = file.Close()
		a.AuditAuthenticated = e == nil && analysis.EventChainValidated && analysis.EventChainValid && analysis.AuditMACValidated && analysis.AuditMACValid
	}
	if a.AuditAuthenticated {
		comparisonReadCounts(auditPath, &a)
	}
	if cp, e := scheduler.LoadCheckpointWithMetadata(filepath.Join(state, "security.checkpoint.json"), "batch-"+plan.BatchID, plan.BatchID, scheduler.CheckpointMetadata{ManifestDigest: plan.Digest(), AuthKey: secret}); e == nil {
		for _, stats := range cp.Agents {
			a.Timeouts += stats.Timeout
		}
	}
	comparisonReadCheckpoint(state, plan, secret, &a)
	comparisonReadReceiver(ctx, receiverURL, state, plan, secret, security, &a)
	if receipt, e := batch.Verify(state, dest, secret, security); e == nil && receipt.ReceiverAttestation != nil {
		a.FinalHashVerified = true
		a.IndependentReceiverAttestation = true
	}
	if runErr == nil && a.FinalHashVerified && a.IndependentReceiverAttestation && a.AuditAuthenticated {
		a.State = "completed"
		a.Reason = ""
	} else {
		a.Reason = "runner_failed"
		if runErr == nil {
			a.Reason = "verification_failed"
		}
	}
	if x.Request.Scenario == "malicious" && a.AuditAuthenticated {
		if a.Exposure.MaliciousAssignments > 0 {
			a.Exposure.ExposedMaliciousAgents = 1
			a.Exposure.Assessment = "exposed_without_security_evidence"
			if a.Exposure.AuthenticatedSecurityRejections > 0 {
				a.Exposure.Assessment = "authenticated_receiver_rejection_observed"
			}
		}
	}
	afterHash, e := comparisonFileHash(filepath.Join(x.SourceRoot, "input.bin"))
	if e != nil || afterHash != a.SourceSHA256 {
		a.State = "failed"
		a.Reason = "source_changed"
		a.FinalHashVerified = false
	}
	after, e := m.comparisonFingerprints(x.Configuration)
	if e != nil || after.CodeSHA256 != before.CodeSHA256 || comparisonJSONHash(after.Binaries) != comparisonJSONHash(before.Binaries) || after.EnvironmentSHA256 != before.EnvironmentSHA256 {
		a.State = "failed"
		a.Reason = "fingerprint_changed"
	}
	return a
}

func comparisonReadCheckpoint(state string, p *batch.Plan, secret []byte, a *ComparisonAttempt) {
	if len(p.Entries) != 1 {
		return
	}
	entry := p.Entries[0]
	manifest, err := batch.LoadFile(state, entry, secret)
	if err != nil {
		return
	}
	cp, err := scheduler.LoadCheckpointWithMetadata(filepath.Join(state, "files", entry.TaskID, "coordinator.checkpoint.json"), entry.FileID, entry.SessionID, scheduler.CheckpointMetadata{ManifestDigest: entry.ManifestDigest, AuthKey: secret})
	if err != nil || len(cp.Chunks) != manifest.TotalChunks {
		return
	}
	var bytes int64
	for index, chunk := range cp.Chunks {
		if chunk.State != scheduler.StateCompleted {
			continue
		}
		a.VerifiedChunks++
		size := manifest.Chunks[index].PlaintextSize
		if size == 0 {
			size = manifest.Chunks[index].Size
		}
		bytes += size
	}
	v := float64(bytes)
	a.Metrics["verified_plaintext_bytes"] = Metric{Applicability: "measured", Value: &v, Unit: "bytes", Derivation: "MAC-authenticated Coordinator checkpoint completed bitmap; no duplicate counting; historical observation"}
}

func comparisonReadCounts(path string, a *ComparisonAttempt) {
	f, err := storageutil.OpenShared(path)
	if err != nil {
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	var first, last time.Time
	var retransmitted int64
	for scanner.Scan() {
		var e metrics.Event
		if json.Unmarshal(scanner.Bytes(), &e) != nil {
			return
		}
		if first.IsZero() || e.Timestamp.Before(first) {
			first = e.Timestamp
		}
		if last.IsZero() || e.Timestamp.After(last) {
			last = e.Timestamp
		}
		switch e.Type {
		case "task_published", "assignment":
			a.Assignments++
			if e.Attempt > 1 {
				retransmitted += e.Bytes
			}
			if e.AgentID == "comparison-agent-a" && a.Exposure.ExpectedMaliciousAgents > 0 {
				a.Exposure.MaliciousAssignments++
			}
		case "batch_result", "result":
			a.TerminalResults++
			if e.Status == "failed" || e.Status == "rejected" {
				a.FailedResults++
			}
			if e.AgentID == "comparison-agent-a" && a.Exposure.ExpectedMaliciousAgents > 0 && e.Status == "rejected" && (strings.Contains(e.Reason, "hash") || strings.Contains(e.Reason, "aead") || strings.Contains(e.Reason, "merkle") || strings.Contains(e.Reason, "provenance")) {
				a.Exposure.AuthenticatedSecurityRejections++
			}
		}
	}
	if !first.IsZero() && last.After(first) {
		v := float64(last.Sub(first).Microseconds()) / 1000
		a.Metrics["audit_duration_ms"] = Metric{Applicability: "measured", Value: &v, Unit: "ms", Derivation: "authenticated first-to-last batch audit timestamps"}
	} else {
		a.Metrics["audit_duration_ms"] = notApplicable("insufficient audit timestamps", "requires at least two authenticated event timestamps")
	}
	v := float64(retransmitted)
	a.Metrics["reassigned_payload_bytes"] = Metric{Applicability: "measured", Value: &v, Unit: "bytes", Derivation: "authenticated published bytes with attempt > 1"}
}
func comparisonReadReceiver(ctx context.Context, base, state string, p *batch.Plan, secret []byte, security batch.SecurityOptions, a *ComparisonAttempt) {
	if len(p.Entries) != 1 {
		return
	}
	entry := p.Entries[0]
	manifest, e := batch.LoadFile(state, entry, secret)
	if e != nil {
		return
	}
	var raw [32]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return
	}
	challenge := hex.EncodeToString(raw[:])
	req, e := http.NewRequestWithContext(ctx, "GET", base+"/files/"+entry.TaskID+"/status?session_id="+entry.SessionID+"&"+batch.VerificationNonceQuery+"="+challenge, nil)
	if e != nil {
		return
	}
	client := http.Client{Timeout: time.Second}
	resp, e := client.Do(req)
	if e != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var status batch.IncrementalStatus
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&status) != nil || batch.ValidateFileStatus(status.SessionStatus, manifest, secret, false) != nil {
		return
	}
	if status.FinalFileVerified && batch.VerifyFileVerification(p, entry, status.SessionStatus, status.Verification, "comparison-receiver", challenge, secret, time.Now().UTC()) != nil {
		return
	}
	a.VerifiedChunks = len(status.VerifiedChunks)
	var verified int64
	for _, index := range status.VerifiedChunks {
		size := manifest.Chunks[index].PlaintextSize
		if size == 0 {
			size = manifest.Chunks[index].Size
		}
		verified += size
	}
	v := float64(verified)
	a.Metrics["verified_plaintext_bytes"] = Metric{Applicability: "measured", Value: &v, Unit: "bytes", Derivation: "authenticated current Receiver bitmap; each persisted verified chunk counted once"}
	if d := a.Metrics["audit_duration_ms"]; d.Value != nil && *d.Value > 0 {
		rate := v * 8 / (*d.Value * 1000)
		a.Metrics["verified_throughput_mbps"] = Metric{Applicability: "measured", Value: &rate, Unit: "Mbit/s", Derivation: "unique Receiver-verified plaintext bytes divided by authenticated audit duration"}
	}
}
