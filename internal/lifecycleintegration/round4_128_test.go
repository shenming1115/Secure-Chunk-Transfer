package lifecycleintegration

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/nats-io/nats.go"
)

// The acceptance fixture creates transfer state, never identities. Its identity
// source is either an existing archive or the explicitly authorized, temporary
// fixture created separately by TestRoundFourCreateIsolatedIdentityFixture.
// An expired identity causes a recorded rejection, not a smaller workload or a
// time/keyring override. Baseline and fixed binaries use exactly this fixture.
type roundFourArchiveKeys struct {
	root, secretFile, tokenFile, heartbeatFile, coordinator, receiver, agent, wrap, xpublic, xprivate string
	coordinatorRing, receiverRing, agentRing                                                          string
	coordinatorID, coordinatorKeyID, receiverID, receiverKeyID, envelopeKeyID, agentID, agentKeyID    string
	security                                                                                          batch.SecurityOptions
	validity                                                                                          []map[string]any
}

// TestRoundFourCreateIsolatedIdentityFixture uses the existing integration-test
// identity helper once, behind an explicit authorization gate. The generated
// identities last one hour and are shared by both binary sets. This does not
// configure an account, broker user, certificate, OS setting or deployed service.
func TestRoundFourCreateIsolatedIdentityFixture(t *testing.T) {
	if os.Getenv("TRANSFER_ROUND4_CREATE_ISOLATED_FIXTURE") != "1" {
		t.Skip("isolated temporary identity creation requires its explicit authorization gate")
	}
	if os.Getenv("TRANSFER_LIFECYCLE_SMOKE") != "1" {
		t.Fatal("isolated identity creation requires the opt-in lifecycle test framework")
	}
	project, err := filepath.Abs(filepath.Join("..", ".."))
	must(t, err)
	validation := filepath.Clean(filepath.Join(project, "..", "validation"))
	out, err := filepath.Abs(os.Getenv("TRANSFER_SMOKE_OUTPUT"))
	must(t, err)
	insideValidation := func(path string) bool {
		rel, relErr := filepath.Rel(validation, path)
		return relErr == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if !insideValidation(out) {
		t.Fatal("temporary identity fixture must be inside this checkout's round4 validation directory")
	}
	// Inspect each writable-root-relative component. EvalSymlinks traverses
	// inaccessible Windows sandbox ancestors even for an ordinary local path.
	// Reject reparse/symlink components without inspecting those ancestors.
	rel, err := filepath.Rel(validation, out)
	must(t, err)
	inspectComponents := func(allowMissing bool) {
		component := validation
		for _, name := range append([]string{"."}, strings.Split(rel, string(filepath.Separator))...) {
			component = filepath.Join(component, name)
			info, statErr := os.Lstat(component)
			if allowMissing && os.IsNotExist(statErr) {
				return
			}
			must(t, statErr)
			if !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				t.Fatal("temporary identity output cannot use a symlink, junction or non-directory component")
			}
		}
	}
	inspectComponents(true)
	must(t, os.MkdirAll(out, 0700))
	inspectComponents(false)
	archive := os.Getenv("TRANSFER_ROUND4_PAYLOAD_ARCHIVE")
	if archive == "" {
		t.Fatal("existing original archive required for unchanged nonidentity test credentials")
	}
	archivePrivate := filepath.Join(archive, "private")
	controlTokenFile := filepath.Join(archivePrivate, "console-control.key")
	_, err = batch.LoadControlToken(controlTokenFile, false)
	must(t, err)
	f := newFixture(t, "round4-isolated-identity")
	f.roundTwoKeys()
	// Reuse the original test HMAC/wrap values; never print their contents.
	for _, name := range []string{"transfer.key", "agent-heartbeat.key", "sender-wrap.key"} {
		data, readErr := os.ReadFile(filepath.Join(archivePrivate, name))
		must(t, readErr)
		f.write(filepath.Join(f.private, name), data)
	}
	// Read the original protected console file directly. Copying it with a
	// generic file writer would discard its protected Windows ACL.
	t.Setenv("TRANSFER_ROUND4_CONTROL_TOKEN_FILE", controlTokenFile)
	k, _ := roundFourArchive(f, f.root)
	for _, record := range k.validity {
		if record["currently_authorized"] != true {
			t.Fatal("new temporary integration-test identity is not currently authorized")
		}
	}
	f.json("isolated-fixture.json", map[string]any{"passed": true, "scope": "temporary isolated loopback integration-test fixture only", "created_at": time.Now().UTC(), "identity_root": f.root, "identity_helper": "existing fixture.roundTwoKeys", "identity_ttl": "one hour from helper activation timestamp", "original_archive": archive, "unchanged_reused_files": []string{"transfer.key", "agent-heartbeat.key", "sender-wrap.key"}, "existing_read_only_control_token_file": controlTokenFile, "persistent_account_or_service_credentials_configured": false, "shared_by_baseline_and_fixed": true, "identity_validity": k.validity})
	t.Logf("shared temporary round-four identity root: %s", f.root)
	for _, record := range k.validity {
		t.Logf("temporary %s identity %s key %s expires %s", record["role"], record["identity"], record["key_id"], record["expires_at"])
	}
}

func roundFourIdentityRecord(t *testing.T, path string) identity.PublicKeyRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	must(t, err)
	var file identity.File
	must(t, json.Unmarshal(data, &file))
	if len(file.Keys) != 1 {
		t.Fatalf("archive requires one unambiguous identity in %s", filepath.Base(path))
	}
	return file.Keys[0]
}

func roundFourArchive(f *fixture, root string) (roundFourArchiveKeys, []byte) {
	t := f.t
	t.Helper()
	var k roundFourArchiveKeys
	var err error
	k.root, err = filepath.Abs(root)
	must(t, err)
	private := filepath.Join(k.root, "private")
	k.secretFile = filepath.Join(private, "transfer.key")
	k.tokenFile = filepath.Join(private, "console-control.key")
	// Round-three uses a version-labelled console credential. Selecting an
	// existing alternative remains explicit; LoadControlToken(create=false).
	if override := os.Getenv("TRANSFER_ROUND4_CONTROL_TOKEN_FILE"); override != "" {
		k.tokenFile = override
	}
	k.heartbeatFile = filepath.Join(private, "agent-heartbeat.key")
	k.coordinator, k.receiver, k.agent = filepath.Join(private, "coordinator.key"), filepath.Join(private, "receiver-evidence.key"), filepath.Join(private, "agent.key")
	k.wrap, k.xprivate = filepath.Join(private, "sender-wrap.key"), filepath.Join(private, "receiver-private.json")
	k.coordinatorRing, k.receiverRing, k.agentRing = filepath.Join(k.root, "coordinator-public.json"), filepath.Join(k.root, "receiver-evidence-public.json"), filepath.Join(k.root, "agent-public.json")
	k.xpublic = filepath.Join(k.root, "receiver-public.json")
	secret, err := configutil.LoadSecret("", k.secretFile, "")
	must(t, err)
	_, err = batch.LoadControlToken(k.tokenFile, false)
	must(t, err)
	_, err = configutil.LoadSecret("", k.heartbeatFile, "")
	must(t, err)
	_, err = transfercrypto.LoadDataKey(k.wrap)
	must(t, err)
	k.security.CoordinatorKeys, err = identity.Load(k.coordinatorRing)
	must(t, err)
	k.security.ReceiverEvidenceKeys, err = identity.Load(k.receiverRing)
	must(t, err)
	k.security.AgentKeys, err = identity.Load(k.agentRing)
	must(t, err)
	k.security.ReceiverPublicKeys, err = keyenvelope.LoadPublic(k.xpublic)
	must(t, err)
	k.security.ReceiverPrivateKeys, err = keyenvelope.LoadPrivate(k.xprivate)
	must(t, err)
	now := time.Now().UTC()
	for _, value := range []struct {
		role, path, key string
		ring            *identity.Keyring
	}{
		{"coordinator", k.coordinatorRing, k.coordinator, k.security.CoordinatorKeys},
		{"receiver-evidence", k.receiverRing, k.receiver, k.security.ReceiverEvidenceKeys},
		{"agent", k.agentRing, k.agent, k.security.AgentKeys},
	} {
		record := roundFourIdentityRecord(t, value.path)
		privateKey, loadErr := transfercrypto.LoadAgentPrivateKey(value.key)
		must(t, loadErr)
		// Match private identity against the public record at its authentic
		// activation timestamp; separately enforce current authorization.
		publicKey, matchErr := value.ring.PublicKey(record.AgentID, record.KeyID, record.ActivatedAt)
		must(t, matchErr)
		if !privateKey.Public().(ed25519.PublicKey).Equal(publicKey) {
			t.Fatalf("archive private/public identity mismatch for %s", value.role)
		}
		authorizedErr := value.ring.CurrentlyAuthorized(record.AgentID, record.KeyID, now)
		item := map[string]any{"role": value.role, "identity": record.AgentID, "key_id": record.KeyID, "activated_at": record.ActivatedAt, "expires_at": record.ExpiresAt, "checked_at": now, "currently_authorized": authorizedErr == nil}
		if authorizedErr != nil {
			item["rejection"] = authorizedErr.Error()
		}
		k.validity = append(k.validity, item)
		switch value.role {
		case "coordinator":
			k.coordinatorID, k.coordinatorKeyID = record.AgentID, record.KeyID
		case "receiver-evidence":
			k.receiverID, k.receiverKeyID = record.AgentID, record.KeyID
		case "agent":
			k.agentID, k.agentKeyID = record.AgentID, record.KeyID
		}
	}
	data, err := os.ReadFile(k.xpublic)
	must(t, err)
	var envelopeFile keyenvelope.PublicFile
	must(t, json.Unmarshal(data, &envelopeFile))
	if len(envelopeFile.Keys) != 1 || envelopeFile.Keys[0].ReceiverID != k.receiverID {
		t.Fatal("archive Receiver encryption identity is ambiguous or mismatched")
	}
	record := envelopeFile.Keys[0]
	k.envelopeKeyID = record.KeyID
	public, err := k.security.ReceiverPublicKeys.PublicKey(k.receiverID, k.envelopeKeyID, record.ActivatedAt)
	must(t, err)
	privateBytes, err := k.security.ReceiverPrivateKeys.PrivateKey(k.receiverID, k.envelopeKeyID, record.ActivatedAt)
	must(t, err)
	privateKey, err := ecdh.X25519().NewPrivateKey(privateBytes)
	must(t, err)
	if !bytes.Equal(privateKey.PublicKey().Bytes(), public) {
		t.Fatal("archive Receiver envelope private/public identity mismatch")
	}
	_, publicErr := k.security.ReceiverPublicKeys.PublicKey(k.receiverID, k.envelopeKeyID, now)
	_, err = k.security.ReceiverPrivateKeys.PrivateKey(k.receiverID, k.envelopeKeyID, now)
	item := map[string]any{"role": "receiver-envelope", "identity": record.ReceiverID, "key_id": record.KeyID, "activated_at": record.ActivatedAt, "expires_at": record.ExpiresAt, "checked_at": now, "currently_authorized": err == nil && publicErr == nil}
	if err != nil {
		item["rejection"] = err.Error()
	} else if publicErr != nil {
		item["rejection"] = publicErr.Error()
	}
	k.validity = append(k.validity, item)
	f.json("identity-validity.json", k.validity)
	return k, secret
}

func (k roundFourArchiveKeys) trust() []string {
	return []string{"--coordinator-public-keyring", k.coordinatorRing, "--receiver-evidence-public-keyring", k.receiverRing, "--agent-public-keyring", k.agentRing}
}

func (k roundFourArchiveKeys) prepare() []string {
	return args(k.trust(), []string{"--manifest-version", "3", "--encrypt-chunks", "--require-key-envelope", "--require-agent-signatures", "--require-evidence-provenance-v2", "--coordinator-id", k.coordinatorID, "--coordinator-key-id", k.coordinatorKeyID, "--coordinator-signing-key-file", k.coordinator, "--receiver-id", k.receiverID, "--receiver-evidence-key-id", k.receiverKeyID, "--receiver-envelope-key-id", k.envelopeKeyID, "--receiver-public-keyring", k.xpublic, "--sender-wrap-key-file", k.wrap})
}

type roundFourWireObservation struct {
	ObservedAt                time.Time                  `json:"observed_at"`
	Kind                      string                     `json:"kind"`
	FileID                    string                     `json:"file_id"`
	SessionID                 string                     `json:"session_id"`
	ChunkIndex                int                        `json:"chunk_index"`
	Attempt                   int                        `json:"attempt"`
	AgentID                   string                     `json:"agent_id"`
	Status                    protocol.ChunkResultStatus `json:"status,omitempty"`
	DurationMS                int64                      `json:"duration_ms,omitempty"`
	AgentSignatureVerified    bool                       `json:"agent_signature_verified,omitempty"`
	ReceiverSignatureVerified bool                       `json:"receiver_signature_verified,omitempty"`
	ContentClaimVerified      bool                       `json:"content_claim_verified,omitempty"`
}

func roundFourCapture(t *testing.T, endpoint string, k roundFourArchiveKeys) (*nats.Conn, func() []roundFourWireObservation) {
	nc, err := nats.Connect(endpoint)
	must(t, err)
	t.Cleanup(nc.Close)
	var mu sync.Mutex
	var observed []roundFourWireObservation
	appendObservation := func(item roundFourWireObservation) { mu.Lock(); observed = append(observed, item); mu.Unlock() }
	for _, subject := range []string{protocol.SubjectChunkTasks, protocol.SubjectChunkTasks + ".*"} {
		_, err = nc.Subscribe(subject, func(msg *nats.Msg) {
			var task protocol.ChunkTask
			if json.Unmarshal(msg.Data, &task) != nil || task.FileID == "" || task.SessionID == "" || task.Attempt < 1 || task.Chunk.Nonce == "" {
				return
			}
			appendObservation(roundFourWireObservation{ObservedAt: time.Now().UTC(), Kind: "assignment", FileID: task.FileID, SessionID: task.SessionID, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, AgentID: task.AgentHint})
		})
		must(t, err)
	}
	_, err = nc.Subscribe(protocol.SubjectChunkResults, func(msg *nats.Msg) {
		var result protocol.ChunkResult
		if json.Unmarshal(msg.Data, &result) != nil {
			return
		}
		item := roundFourWireObservation{ObservedAt: time.Now().UTC(), Kind: "result", FileID: result.FileID, SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: result.Status, DurationMS: result.DurationMS}
		public, keyErr := k.security.AgentKeys.PublicKey(result.AgentID, result.AgentKeyID, result.CompletedAt)
		item.AgentSignatureVerified = keyErr == nil && transfercrypto.VerifyAgentResultSignature(public, result)
		if result.Receipt != nil {
			receipt := result.Receipt
			receiverKey, receiverErr := k.security.ReceiverEvidenceKeys.PublicKey(receipt.DestinationID, receipt.ReceiverKeyID, result.CompletedAt)
			item.ReceiverSignatureVerified = receiverErr == nil && transfercrypto.VerifyReceiverReceipt(receiverKey, *receipt)
			item.ContentClaimVerified = receipt.ContentProof != nil && keyErr == nil && transfercrypto.VerifyAgentDeliveryClaimSignature(public, *receipt.ContentProof)
		}
		appendObservation(item)
	})
	must(t, err)
	must(t, nc.Flush())
	return nc, func() []roundFourWireObservation {
		mu.Lock()
		defer mu.Unlock()
		return append([]roundFourWireObservation(nil), observed...)
	}
}

// Called only after the complete event stream independently passed its hash
// chain and secret-rooted MAC checks. Storage fields measure whole function
// calls (CPU, lock waiting and durable I/O), never pure disk latency.
func roundFourEventTimings(path string, wire []roundFourWireObservation) (map[string]any, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	types := map[string]int{}
	stageUS, stageSamples := map[string]float64{}, map[string]int{}
	var first, last time.Time
	for {
		var event metrics.Event
		if err := decoder.Decode(&event); err == io.EOF {
			break
		} else if err != nil {
			return nil, err
		}
		types[event.Type]++
		if first.IsZero() {
			first = event.Timestamp
		}
		last = event.Timestamp
		if timings, ok := event.Metrics["storage_timing_us"].(map[string]any); ok {
			for name, raw := range timings {
				if value, ok := raw.(float64); ok {
					stageUS[name] += value
					stageSamples[name]++
				}
			}
		}
	}
	assignments, accepted, rejected, failed := 0, 0, 0, 0
	var durations []int64
	unique := map[string]bool{}
	for _, item := range wire {
		if item.Kind == "assignment" {
			assignments++
			continue
		}
		switch item.Status {
		case protocol.ResultAccepted, protocol.ResultCompleted:
			accepted++
			durations = append(durations, item.DurationMS)
			unique[fmt.Sprintf("%s:%d", item.SessionID, item.ChunkIndex)] = true
		case protocol.ResultRejected:
			rejected++
		case protocol.ResultFailed:
			failed++
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	value := map[string]any{"event_types": types, "first_event_at": first, "last_event_at": last, "event_timestamp_span_seconds": last.Sub(first).Seconds(), "storage_function_timing_sum_us": stageUS, "storage_function_timing_samples": stageSamples, "storage_timing_scope": "whole function elapsed time including CPU, lock waits and durable I/O; accumulated publication windows are not per-chunk disk service times", "observed_assignments": assignments, "observed_accepted_or_completed_results": accepted, "observed_rejected_results": rejected, "observed_failed_results": failed, "observed_unique_accepted_chunks": len(unique), "expected_unique_chunks": 128, "accepted_agent_duration_samples": len(durations)}
	if len(durations) > 0 {
		value["accepted_agent_duration_min_ms"] = durations[0]
		value["accepted_agent_duration_max_ms"] = durations[len(durations)-1]
		median := float64(durations[len(durations)/2])
		if len(durations)%2 == 0 {
			median = (median + float64(durations[len(durations)/2-1])) / 2
		}
		value["accepted_agent_duration_median_ms"] = median
		value["accepted_agent_duration_p95_ms"] = durations[(95*len(durations)-1)/100]
	}
	return value, nil
}

// TestRoundFour128BrowserControls is an opt-in same-scale acceptance run, not a
// matrix. TRANSFER_SMOKE_BIN selects baseline or fixed binaries. There is no
// reduced substitute and the browser's final completion deadline is 65 seconds.
func TestRoundFour128BrowserControls(t *testing.T) {
	f := newFixture(t, "round4-128-browser")
	identityRoot, payloadRoot := os.Getenv("TRANSFER_ROUND4_IDENTITY_ARCHIVE"), os.Getenv("TRANSFER_ROUND4_PAYLOAD_ARCHIVE")
	if identityRoot == "" || payloadRoot == "" {
		t.Fatal("explicit existing identity and original payload archives required")
	}
	script := os.Getenv("TRANSFER_ROUND4_128_BROWSER_SCRIPT")
	if script == "" || os.Getenv("TRANSFER_PLAYWRIGHT_PACKAGE") == "" {
		t.Fatal("existing Playwright package and explicit round-four browser script required")
	}
	node, err := exec.LookPath("node")
	must(t, err)
	startedAt := time.Now().UTC()
	state := filepath.Join(f.root, "state")
	result := map[string]any{"passed": false, "validation_class": "same-scale-local-process-browser", "source_label": os.Getenv("TRANSFER_ROUND4_SOURCE_LABEL"), "started_at": startedAt, "identity_archive": identityRoot, "payload_archive": payloadRoot, "files": 2, "logical_bytes": 4 << 20, "chunk_bytes": 32768, "total_chunks": 128, "maximum_inflight": 1, "sender_rate_bytes_per_second": 262144, "sender_burst_bytes": 4096, "coordinator_rate_role": "lease budgeting only", "final_browser_completion_deadline_seconds": 65, "nominal_sender_bandwidth_lower_bound_seconds": 16, "vm_experiment": "deferred"}
	var secret []byte
	var observations func() []roundFourWireObservation
	// Registered first: child handles close before offline event validation.
	t.Cleanup(func() {
		result["finished_at"] = time.Now().UTC()
		result["elapsed_seconds"] = time.Since(startedAt).Seconds()
		if observations != nil {
			f.json("wire-observations.json", observations())
		}
		if eventFile, openErr := os.Open(filepath.Join(state, "events.jsonl")); openErr == nil {
			analysis, analysisErr := metrics.AnalyzeJSONLWithAuditKey(eventFile, nil, secret)
			_ = eventFile.Close()
			if analysisErr != nil {
				result["event_analysis_error"] = analysisErr.Error()
				result["passed"] = false
				t.Error(analysisErr)
			} else {
				f.json("authenticated-event-analysis.json", analysis)
				result["event_chain_verified"] = analysis.EventChainValidated && analysis.EventChainValid && analysis.EventChainErrors == 0
				result["event_audit_mac_verified"] = analysis.AuditMACValidated && analysis.AuditMACValid && analysis.AuditMACErrors == 0
				if !analysis.EventChainValidated || !analysis.EventChainValid || !analysis.AuditMACValidated || !analysis.AuditMACValid {
					result["passed"] = false
					t.Error("round-four event authentication incomplete or invalid")
				} else {
					var wire []roundFourWireObservation
					if observations != nil {
						wire = observations()
					}
					stages, err := roundFourEventTimings(filepath.Join(state, "events.jsonl"), wire)
					if err != nil {
						result["passed"] = false
						t.Error(err)
					} else {
						f.json("authenticated-stage-timings.json", stages)
					}
				}
			}
		} else if result["passed"] == true {
			result["passed"] = false
			result["event_analysis_error"] = openErr.Error()
			t.Error("successful run lacks authenticated events")
		}
		f.json("result.json", result)
	})
	k, loadedSecret := roundFourArchive(f, identityRoot)
	secret = loadedSecret
	source, destination := filepath.Join(f.root, "source"), filepath.Join(f.root, "destination")
	must(t, os.Mkdir(source, 0700))
	must(t, os.Mkdir(destination, 0700))
	payloadHashes := map[string]string{}
	for _, name := range []string{"foreground.bin", "background.bin"} {
		data, readErr := os.ReadFile(filepath.Join(payloadRoot, "source", name))
		must(t, readErr)
		if len(data) != 2<<20 {
			t.Fatalf("original archive %s is not exactly 2 MiB", name)
		}
		f.write(filepath.Join(source, name), data)
		digest := sha256.Sum256(data)
		payloadHashes[name] = hex.EncodeToString(digest[:])
	}
	f.json("payload-sha256.json", payloadHashes)
	common := []string{"--state", state, "--secret-file", k.secretFile}
	prepare := f.start("prepare", f.exe("transfer-batch"), args([]string{"prepare"}, common, []string{"--source-root", source, "--chunk-size", "32768"}, k.prepare(), []string{"."})...)
	select {
	case <-prepare.done:
	case <-time.After(15 * time.Second):
		prepare.stop()
		t.Fatal("secure prepare deadline")
	}
	if prepare.err != nil {
		result["blocked_before_transfer"] = true
		result["blocker"] = "fresh secure prepare rejected existing identity; inspect identity-validity.json and prepare.log"
		t.Fatalf("fresh secure prepare rejected existing identity (archive unchanged); evidence %s", f.root)
	}
	plan, err := batch.Load(state, secret, k.security)
	must(t, err)
	chunks := 0
	for _, entry := range plan.Entries {
		chunks += entry.TotalChunks
	}
	if len(plan.Entries) != 2 || chunks != 128 || plan.Version != batch.SecureVersion || plan.Security.ManifestVersion != 3 || !plan.Security.Encrypted || !plan.Security.RequireAgentSignatures || !plan.Security.RequireProvenanceV2 {
		t.Fatal("same-scale signed security parameters changed")
	}
	result["batch_id"] = plan.BatchID
	senderAddress, receiverAddress, consoleAddress := freeAddress(t), freeAddress(t), freeAddress(t)
	f.start("sender", f.exe("transfer-batch"), args([]string{"serve-sender"}, common, k.trust(), []string{"--source-root", source, "--listen", senderAddress, "--sender-wrap-key-file", k.wrap, "--rate", "262144", "--burst", "4096"})...)
	receiver := f.start("receiver", f.exe("transfer-batch"), args([]string{"serve-receiver"}, common, k.trust(), []string{"--dest-root", destination, "--listen", receiverAddress, "--receiver-private-keyring", k.xprivate, "--receiver-evidence-private-key-file", k.receiver, "--conflict", "fail"})...)
	waitTCP(t, senderAddress)
	waitTCP(t, receiverAddress)
	natsURL := f.nats()
	f.start("agent", f.exe("agent"), "-id", k.agentID, "-nats", natsURL, "-heartbeat-key-file", k.heartbeatFile, "-workers", "2", "-agent-key-file", k.agent, "-agent-key-id", k.agentKeyID, "-evidence-provenance-v2")
	nc, capture := roundFourCapture(t, natsURL, k)
	observations = capture
	token, err := batch.LoadControlToken(k.tokenFile, false)
	must(t, err)
	controlStore, err := batch.OpenControl(state, plan, token)
	must(t, err)
	runArgs := args([]string{"run"}, common, k.trust(), []string{"--sender", "http://" + senderAddress, "--receiver", "http://" + receiverAddress, "--nats", natsURL, "--max-inflight", "1", "--rate", "262144", "--tick", "25ms", "--timeout", "5s", "--run-timeout", "100s", "--control-token-file", k.tokenFile})
	owner := f.start("owner-before", f.exe("transfer-batch"), runArgs...)
	eventually(t, 10, "connected scheduler owner", func() bool { s, e := controlStore.Snapshot(); return e == nil && s.Connected(time.Now()) })
	f.start("console", f.exe("transferctl"), "console", "--state", state, "--secret-file", k.secretFile, "--control-token-file", k.tokenFile, "--coordinator-keyring", k.coordinatorRing, "--receiver", "http://"+receiverAddress, "--listen", consoleAddress, "--refresh", "100ms")
	waitTCP(t, consoleAddress)
	output := filepath.Join(f.root, "browser")
	must(t, os.Mkdir(output, 0700))
	previous := map[string]string{}
	for name, value := range map[string]string{"TRANSFER_CONSOLE_URL": "http://" + consoleAddress, "TRANSFER_CONSOLE_OUTPUT": output, "TRANSFER_CONSOLE_TOKEN_FILE": k.tokenFile} {
		previous[name] = os.Getenv(name)
		must(t, os.Setenv(name, value))
	}
	browser := f.start("browser", node, "--preserve-symlinks", "--preserve-symlinks-main", script)
	for name, value := range previous {
		must(t, os.Setenv(name, value))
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
				t.Fatalf("browser ended before %s; evidence %s", name, f.root)
			default:
			}
			_, e := os.Stat(filepath.Join(output, name))
			return e == nil
		})
	}
	waitSignal("owner-restart.request", 45)
	paused, err := controlStore.Snapshot()
	must(t, err)
	if paused.Batch.Phase != "paused" || paused.InFlight("") != 0 {
		t.Fatal("actual owner is not paused and drained")
	}
	flushTaskCallbacks(t, nc)
	before := len(capture())
	duplicate := f.start("duplicate-owner-rejected", f.exe("transfer-batch"), append(runArgs, "--resume")...)
	f.wait(duplicate, 10, false)
	log, err := os.ReadFile(filepath.Join(f.root, "duplicate-owner-rejected.log"))
	must(t, err)
	if !strings.Contains(string(log), "another") || !strings.Contains(string(log), "process") {
		t.Fatal("duplicate owner rejection is not an ownership conflict")
	}
	owner.stop()
	withoutControl := []string{}
	for i := 0; i < len(runArgs); i++ {
		if runArgs[i] == "--control-token-file" {
			i++
			continue
		}
		withoutControl = append(withoutControl, runArgs[i])
	}
	f.wait(f.start("control-token-omission-rejected", f.exe("transfer-batch"), append(withoutControl, "--resume")...), 10, false)
	log, err = os.ReadFile(filepath.Join(f.root, "control-token-omission-rejected.log"))
	must(t, err)
	if !strings.Contains(string(log), "saved console controls require --control-token-file") {
		t.Fatal("saved pause could be bypassed without the token")
	}
	owner = f.start("owner-after", f.exe("transfer-batch"), append(runArgs, "--resume")...)
	eventually(t, 10, "restarted owner preserves drained pause", func() bool {
		s, e := controlStore.Snapshot()
		return e == nil && s.Owner != paused.Owner && s.Connected(time.Now()) && s.Batch.Phase == "paused" && s.InFlight("") == 0
	})
	time.Sleep(250 * time.Millisecond)
	flushTaskCallbacks(t, nc)
	if len(capture()) != before {
		t.Fatal("paused restarted owner published additional work")
	}
	result["owner_crash_restart_preserved_pause"] = true
	f.write(filepath.Join(output, "owner-restart.ready"), []byte("actual paused owner crashed and restarted without admission\n"))
	waitSignal("receiver-offline.request", 85)
	f.wait(owner, 10, true)
	f.wait(f.start("verify", f.exe("transfer-batch"), args([]string{"verify"}, common, k.trust(), []string{"--dest-root", destination})...), 15, true)
	receipt, err := batch.Verify(state, destination, secret, k.security)
	must(t, err)
	if receipt.ReceiverAttestation == nil || len(receipt.ReceiverAttestation.Files) != 2 {
		t.Fatal("independent Receiver attestation does not cover the exact two-file plan")
	}
	for _, entry := range plan.Entries {
		wanted, e := os.ReadFile(filepath.Join(source, entry.RelativePath))
		must(t, e)
		got, e := os.ReadFile(filepath.Join(destination, entry.RelativePath))
		must(t, e)
		if !bytes.Equal(wanted, got) {
			t.Fatal("independent destination bytes mismatch")
		}
	}
	flushTaskCallbacks(t, nc)
	verified := map[string]bool{}
	for _, item := range capture() {
		if item.Kind == "result" && (item.Status == protocol.ResultAccepted || item.Status == protocol.ResultCompleted) {
			if !item.AgentSignatureVerified || !item.ReceiverSignatureVerified || !item.ContentClaimVerified {
				t.Fatal("actual accepted result lacks independent signature/provenance verification")
			}
			verified[fmt.Sprintf("%s:%d", item.SessionID, item.ChunkIndex)] = true
		}
	}
	if len(verified) != 128 {
		t.Fatalf("authenticated observed chunk coverage %d/128", len(verified))
	}
	receiver.stop()
	f.write(filepath.Join(output, "receiver-offline.ready"), []byte("independent completion and exact bytes verified before owned Receiver stop\n"))
	f.wait(browser, 20, true)
	result["passed"] = true
	result["independently_verified_unique_chunks"] = len(verified)
	result["final_receiver_attestation_and_exact_bytes_verified"] = true
	result["duplicate_owner_and_control_omission_rejected"] = true
	result["performance_conclusion"] = "one same-scale run; use browser-stage-timings and authenticated events for elapsed stages, not nominal bandwidth as a durable-I/O completion estimate"
}
