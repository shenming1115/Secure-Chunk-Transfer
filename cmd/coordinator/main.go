package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/preflight"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/reload"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/tlsutil"
	"github.com/nats-io/nats.go"
)

const (
	schedulingModeAdaptiveTargeted   = "adaptive-targeted"
	schedulingModeBaselineShared     = "baseline-shared"
	schedulingModeVerificationDriven = "verification-driven"
	schedulingModePerformanceOnly    = "performance-only"
	schedulingModeVerificationOnly   = "verification-only"
	schedulingModeVerificationFixed  = "verification-driven-fixed"
	schedulingModeDualTrustAdaptive  = "dual-trust-adaptive"
	schedulingModeDualTrustRepeat3   = "dual-trust-adaptive-repeat3"
	schedulingModeProvenance         = "dual-trust-provenance-v1"
	schedulingModeProvenanceV2       = "dual-trust-provenance-v2"
)

func main() {
	filePath := flag.String("file", "", "path to source file")
	fileVersion := flag.String("file-version", "1", "logical source file version bound into authenticated chunk metadata")
	keyID := flag.String("key-id", "hmac-default", "manifest authentication key identifier for rotation/audit")
	senderURL := flag.String("sender", "http://localhost:9000", "sender base URL")
	receiverURL := flag.String("receiver", "http://localhost:9001", "receiver base URL")
	receiversSpec := flag.String("receivers", "", "multi-receiver lanes as id=url,id=url; one entry is equivalent to -receiver")
	receiverUnreachableTimeout := flag.Duration("receiver-unreachable-timeout", 30*time.Second, "multi-receiver only: fail a lane whose Receiver status probe keeps failing this long; 0 disables")
	natsURL := flag.String("nats", nats.DefaultURL, "NATS URL")
	secret := flag.String("secret", "", "shared HMAC secret")
	secretFile := flag.String("secret-file", "", "read the HMAC secret from a file; TRANSFER_SECRET is the fallback")
	natsUser := flag.String("nats-user", "", "NATS username")
	natsPassword := flag.String("nats-password", "", "NATS password")
	natsToken := flag.String("nats-token", "", "NATS token")
	natsCreds := flag.String("nats-creds", "", "NATS credentials file")
	natsCA := flag.String("nats-ca", "", "NATS TLS CA file")
	natsCert := flag.String("nats-cert", "", "NATS TLS client certificate")
	natsKey := flag.String("nats-key", "", "NATS TLS client key")
	useJetStream := flag.Bool("jetstream", false, "persist tasks and results with JetStream")
	strictTargeting := flag.Bool("strict-targeting", true, "require an authenticated targeted agent for proposal modes instead of shared fallback")
	schedulerConfigPath := flag.String("scheduler-config", "", "JSON scheduler scoring, penalty, load, exploration, and quarantine configuration")
	agentInventoryPath := flag.String("agent-inventory", "", "authenticated administrator-controlled Agent failure-domain inventory")
	agentInventorySecretFile := flag.String("agent-inventory-secret-file", "", "dedicated trusted-inventory HMAC secret file; transfer secret is compatibility fallback")
	inventoryReloadInterval := flag.Duration("agent-inventory-reload-interval", 2*time.Second, "trusted inventory reload interval; 0 disables")
	checkpointPath := flag.String("checkpoint", "", "persist coordinator state to this JSON file")
	resume := flag.Bool("resume", false, "resume coordinator state from -checkpoint")
	resumeRetention := flag.Duration("resume-retention", 24*time.Hour, "coordinator checkpoint retention before expiry")
	eventLogPath := flag.String("event-log", "", "append chunk-level assignment/result/final events as JSONL")
	httpCA := flag.String("http-ca", "", "CA used to verify receiver HTTPS status")
	httpCert := flag.String("http-cert", "", "HTTPS client certificate used for receiver status")
	httpKey := flag.String("http-key", "", "HTTPS client private key used for receiver status")
	httpServerName := flag.String("http-server-name", "", "optional receiver HTTPS server-name override")
	debugListen := flag.String("debug-listen", "", "optional pprof and Prometheus-style metrics listen address")
	chunkSize := flag.Int64("chunk-size", 1048576, "chunk size in bytes")
	timeout := flag.Duration("timeout", 5*time.Second, "task lease timeout")
	maxAttempts := flag.Int("max-attempts", 3, "maximum attempts per chunk")
	maxInFlight := flag.Int("max-in-flight", 0, "maximum active chunk leases for this transfer; 0 unlimited")
	maxInFlightPerAgent := flag.Int("max-in-flight-per-agent", 0, "explicit override of scheduler Agent concurrency; omitted keeps config, explicit 0 unlimited")
	maxInFlightPerLane := flag.Int("max-in-flight-per-lane", 0, "multi-receiver only: maximum active assignments per lane; 0 unlimited")
	trustSnapshotInterval := flag.Duration("trust-snapshot-interval", 0, "multi-receiver only: read-only trust observations; 0 disables all added events")
	senderRate := flag.Int64("sender-rate-bytes-per-second", 0, "sender's configured payload rate for lease budgeting; does not configure the sender; requires bounded -max-in-flight")
	tick := flag.Duration("tick", 500*time.Millisecond, "scheduler loop interval")
	agentHeartbeatTTL := flag.Duration("agent-heartbeat-ttl", scheduler.DefaultAgentHeartbeatTTL, "how long an agent heartbeat remains eligible for targeted scheduling")
	initialAgentWait := flag.Duration("initial-agent-wait", time.Second, "bounded startup window for the first authenticated agent heartbeat before scheduling begins")
	heartbeatKeyringPath := flag.String("heartbeat-keyring", "", "JSON mapping agent IDs to heartbeat HMAC key-file paths")
	requireAuthenticatedHeartbeats := flag.Bool("require-authenticated-heartbeats", false, "reject unsigned/unknown agent capacity reports")
	agentPublicKeyringPath := flag.String("agent-public-keyring", "", "versioned Ed25519 Agent public-key lifecycle keyring")
	receiverEvidenceKeyringPath := flag.String("receiver-evidence-keyring", "", "trusted Receiver Ed25519 evidence keyring; required for provenance-v2")
	requireAgentSignatures := flag.Bool("require-agent-signatures", false, "reject unsigned legacy Agent heartbeats and results")
	agentKeyringReloadInterval := flag.Duration("agent-keyring-reload-interval", 2*time.Second, "poll interval for atomic Agent public-keyring reload; 0 disables")
	capabilitySigningKeyFile := flag.String("capability-signing-key-file", "", "Coordinator Ed25519 private key used to issue assignment capabilities")
	capabilitySigningKeyID := flag.String("capability-signing-key-id", "", "Coordinator capability signing key ID")
	capabilityIssuerID := flag.String("capability-issuer-id", "coordinator", "stable capability issuer identity")
	capabilityPublicKeyringPath := flag.String("capability-public-keyring", "", "trusted Coordinator Ed25519 capability issuer keyring")
	capabilityTTL := flag.Duration("capability-ttl", 30*time.Second, "short capability validity window")
	requireCapabilities := flag.Bool("require-capabilities", false, "require scoped capabilities for fetch, delivery, and result publication")
	schedulingMode := flag.String("mode", schedulingModeDualTrustAdaptive, "scheduling mode: performance-only, verification-only, verification-driven-fixed, dual-trust-adaptive, dual-trust-adaptive-repeat3 (candidate), verification-driven (legacy alias), adaptive-targeted (legacy), or baseline-shared (legacy)")
	manifestPath := flag.String("manifest", "", "load existing manifest JSON")
	manifestOut := flag.String("manifest-out", "transfer-manifest.json", "path to save generated manifest JSON")
	prepareOnly := flag.Bool("prepare-only", false, "generate manifest JSON and exit without publishing tasks")
	manifestVersion := flag.Int("manifest-version", 2, "manifest schema version: 2, 3, or 4")
	verificationMode := flag.String("verification-mode", manifest.VerificationFullList, "v3 verification mode: full-list or merkle-root")
	encryptChunks := flag.Bool("encrypt-chunks", false, "encrypt v3 chunk payloads with XChaCha20-Poly1305")
	dataKeyFile := flag.String("data-key-file", "", "file containing the per-session data key (unpadded base64); never logged")
	generateDataKey := flag.Bool("generate-data-key", false, "securely create -data-key-file when generating an encrypted manifest")
	storageProfile := flag.String("storage-profile", manifest.StorageProfileReplicated, "storage profile: replicated or erasure-coded")
	erasureDataShards := flag.Int("erasure-data-shards", 4, "v4 erasure data shards per group")
	erasureParityShards := flag.Int("erasure-parity-shards", 2, "v4 erasure parity shards per group")
	flag.Parse()
	if *trustSnapshotInterval < 0 {
		log.Fatal("trust-snapshot-interval cannot be negative")
	}
	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) { explicitFlags[f.Name] = true })
	observability.Start(*debugListen)
	if *maxInFlight < 0 || *maxInFlightPerAgent < 0 || *maxInFlightPerLane < 0 || *senderRate < 0 {
		log.Fatal("concurrency and rate values must be non-negative")
	}
	if *senderRate > 0 && *maxInFlight == 0 {
		log.Fatal("-sender-rate-bytes-per-second requires a positive -max-in-flight for a bounded lease budget")
	}

	if *filePath == "" && *manifestPath == "" {
		log.Fatal("either -file or -manifest is required")
	}
	receiverLanes, err := parseReceiverLanes(*receiversSpec)
	if err != nil {
		log.Fatal(err)
	}
	if len(receiverLanes) == 1 {
		// A single configured Receiver is exactly the stage0 transfer.
		*receiverURL = receiverLanes[0].URL
		receiverLanes = nil
	}
	if len(receiverLanes) > 1 && isProvenanceMode(*schedulingMode) {
		log.Fatal("multi-receiver mode does not yet support provenance-v1/v2 policies (single evidence destination); see docs/multi-receiver/DESIGN.md D7")
	}
	secretBytes, err := configutil.LoadSecret(*secret, *secretFile, "TRANSFER_SECRET")
	if err != nil {
		log.Fatal(err)
	}
	if err := validateSchedulingMode(*schedulingMode); err != nil {
		log.Fatal(err)
	}
	heartbeatKeyring, err := configutil.LoadKeyring(*heartbeatKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	agentPublicKeyring, err := identity.Load(*agentPublicKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	if *requireAgentSignatures && agentPublicKeyring == nil {
		log.Fatal("-require-agent-signatures requires -agent-public-keyring")
	}
	if isProvenanceMode(*schedulingMode) && (!*requireAgentSignatures || agentPublicKeyring == nil) {
		log.Fatal("provenance policy requires strict Agent signatures and keyring")
	}
	capabilityIssuerRing, err := identity.Load(*capabilityPublicKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	var capabilityIssuer *capability.Issuer
	var capabilityVerifier *capability.Verifier
	if *capabilitySigningKeyFile != "" {
		privateKey, loadErr := transfercrypto.LoadAgentPrivateKey(*capabilitySigningKeyFile)
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		capabilityIssuer = &capability.Issuer{IssuerID: *capabilityIssuerID, KeyID: *capabilitySigningKeyID, PrivateKey: privateKey, TTL: *capabilityTTL}
	}
	if capabilityIssuerRing != nil {
		capabilityVerifier = capability.NewVerifier(capabilityIssuerRing, agentPublicKeyring, 100000)
	}
	if *requireCapabilities && (!*requireAgentSignatures || agentPublicKeyring == nil || capabilityIssuer == nil || capabilityVerifier == nil || *capabilitySigningKeyID == "" || *capabilityTTL <= 0 || *capabilityTTL > capability.MaxLifetime) {
		log.Fatal("-require-capabilities requires strict Agent signatures, Agent/issuer public keyrings, and a valid capability signing key configuration")
	}
	if *requireCapabilities && *schedulingMode == schedulingModeBaselineShared {
		log.Fatal("strict capabilities require a targeted scheduling mode")
	}
	agentReplay := identity.NewReplayVerifier(2*(*agentHeartbeatTTL), 100_000)
	statusClient, err := tlsutil.HTTPClient(*httpCA, *httpCert, *httpKey, *httpServerName, 5*time.Second)
	if err != nil {
		log.Fatal(err)
	}

	var dataKey []byte
	needsDataKey := *encryptChunks || *storageProfile == manifest.StorageProfileErasureCoded
	if *storageProfile == manifest.StorageProfileErasureCoded && *manifestVersion != 4 {
		log.Fatal("erasure-coded storage requires -manifest-version 4")
	}
	if needsDataKey {
		if (*manifestVersion != 3 && *manifestVersion != 4) || *dataKeyFile == "" {
			log.Fatal("encrypted/v4 transfers require -manifest-version 3 or 4 and -data-key-file")
		}
		if *generateDataKey {
			dataKey, err = transfercrypto.GenerateDataKey()
			if err == nil {
				err = writeNewDataKey(*dataKeyFile, dataKey)
			}
		} else {
			dataKey, err = transfercrypto.LoadDataKey(*dataKeyFile)
		}
		if err != nil {
			log.Fatal(err)
		}
	}
	m, err := loadOrGenerateManifestProfile(*manifestPath, *filePath, *fileVersion, *keyID, *chunkSize, secretBytes, *manifestOut, *manifestVersion, *verificationMode, dataKey, *storageProfile, erasure.Profile{DataShards: *erasureDataShards, ParityShards: *erasureParityShards})
	if err != nil {
		log.Fatal(err)
	}
	if *requireCapabilities && m.FormatVersion < manifest.FormatVersion3 {
		log.Fatal("strict capabilities require a secure v3/v4 manifest")
	}
	if *prepareOnly {
		log.Printf("manifest prepared at %s; session_id=%s chunks=%d", *manifestOut, m.SessionID, m.TotalChunks)
		return
	}
	recorder, err := transfermetrics.NewRecorderWithKey(*eventLogPath, secretBytes)
	if err != nil {
		log.Fatal(err)
	}
	defer recorder.Close()

	nc, err := natsutil.Connect(natsutil.Config{URL: *natsURL, Name: "secure-transfer-coordinator", User: *natsUser, Password: *natsPassword, Token: *natsToken, Creds: *natsCreds, CA: *natsCA, Cert: *natsCert, Key: *natsKey})
	if err != nil {
		log.Fatal(err)
	}
	defer nc.Close()
	var js nats.JetStreamContext
	if *useJetStream {
		js, err = nc.JetStream()
		if err != nil {
			log.Fatal(err)
		}
		if err := natsutil.EnsureTransferStream(js); err != nil {
			log.Fatal(err)
		}
	}

	schedulerConfig, err := scheduler.LoadConfig(*schedulerConfigPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := applyAgentConcurrencyOverride(&schedulerConfig, *maxInFlightPerAgent, explicitFlags["max-in-flight-per-agent"]); err != nil {
		log.Fatal(err)
	}
	leaseTimeout := *timeout
	if *senderRate > 0 {
		var largest int64
		for _, chunk := range m.Chunks {
			if chunk.Size > largest {
				largest = chunk.Size
			}
		}
		leaseTimeout, err = qos.LeaseBudget(*timeout, largest, *senderRate, 0, *maxInFlight)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("QoS sender_rate_bytes_per_second=%d max_in_flight=%d lease_budget=%s", *senderRate, *maxInFlight, leaseTimeout)
	}
	inventorySecret := secretBytes
	if *agentInventorySecretFile != "" {
		inventorySecret, err = configutil.LoadSecret("", *agentInventorySecretFile, "TRANSFER_INVENTORY_SECRET")
		if err != nil {
			log.Fatal(err)
		}
	}
	trustedInventory, err := scheduler.LoadTrustedInventory(*agentInventoryPath, inventorySecret)
	if err != nil {
		log.Fatal(err)
	}
	if schedulerConfig.EnableDiversityScheduling && trustedInventory == nil {
		log.Fatal("diversity scheduling requires -agent-inventory")
	}
	if len(receiverLanes) > 1 {
		if err := validateLanesAgainstManifest(receiverLanes, m); err != nil {
			log.Fatal(err)
		}
		code := runMultiReceiver(multiReceiverOptions{
			lanes: receiverLanes, m: m, secret: secretBytes, nc: nc, js: js, useJetStream: *useJetStream, recorder: recorder,
			newState: func() *scheduler.State {
				return scheduler.NewStateWithConfig(m.TotalChunks, *maxAttempts, leaseTimeout, schedulerConfig)
			},
			checkpointPath: *checkpointPath, resume: *resume, resumeRetention: *resumeRetention, maxAttempts: *maxAttempts,
			maxInFlightPerAgent: *maxInFlightPerAgent, maxInFlightPerAgentExplicit: explicitFlags["max-in-flight-per-agent"],
			maxInFlightPerLane:    *maxInFlightPerLane,
			trustSnapshotInterval: *trustSnapshotInterval,
			leaseTimeout:          leaseTimeout, leaseTimeoutExplicit: explicitFlags["timeout"] || explicitFlags["sender-rate-bytes-per-second"],
			trustedInventory: trustedInventory, inventorySecret: inventorySecret, inventoryPath: *agentInventoryPath, inventoryReloadInterval: *inventoryReloadInterval,
			statusClient: statusClient, mode: *schedulingMode,
			agentPublicKeyring: agentPublicKeyring, agentPublicKeyringPath: *agentPublicKeyringPath, agentKeyringReloadInterval: *agentKeyringReloadInterval,
			agentReplay: agentReplay, requireAgentSignatures: *requireAgentSignatures,
			capabilityIssuer: capabilityIssuer, capabilityVerifier: capabilityVerifier, requireCapabilities: *requireCapabilities,
			heartbeatKeyring: heartbeatKeyring, requireAuthenticatedHeartbeats: *requireAuthenticatedHeartbeats,
			agentHeartbeatTTL: *agentHeartbeatTTL, initialAgentWait: *initialAgentWait, tick: *tick, maxInFlight: *maxInFlight,
			senderURL: *senderURL, strictTargeting: *strictTargeting, unreachableTimeout: *receiverUnreachableTimeout,
		})
		recorder.Close()
		nc.Close()
		os.Exit(code)
	}
	state := scheduler.NewStateWithConfig(m.TotalChunks, *maxAttempts, leaseTimeout, schedulerConfig)
	state.Inventory = trustedInventory
	state.ConfigurePlacement(m)
	checkpointMetadata := scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(m), Lifecycle: "active", ExpiresAt: time.Now().UTC().Add(*resumeRetention), AuthKey: secretBytes}
	if *resume {
		if *checkpointPath == "" {
			log.Fatal("-resume requires -checkpoint")
		}
		state, err = scheduler.LoadCheckpointWithMetadata(*checkpointPath, m.FileID, m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(m), AuthKey: secretBytes})
		if err != nil {
			log.Fatal(err)
		}
		if err := validateCheckpointChunkSet(state, m.TotalChunks); err != nil {
			log.Fatal(err)
		}
		if (state.IsProvenancePolicy() || isProvenanceMode(*schedulingMode)) && (state.Policy != schedulerPolicyForMode(*schedulingMode) || state.Config.Digest() != schedulerConfig.Digest()) {
			log.Fatal("resume cannot migrate evidence policy/config; start a fresh session")
		}
		if err := applyAgentConcurrencyOverride(&state.Config, *maxInFlightPerAgent, explicitFlags["max-in-flight-per-agent"]); err != nil {
			log.Fatal(err)
		}
		if explicitFlags["timeout"] || explicitFlags["sender-rate-bytes-per-second"] {
			state.LeaseTimeout = leaseTimeout
		}
		log.Printf("resumed checkpoint=%s completed=%d", *checkpointPath, state.TerminalCount())
		recovered, statusErr := fetchReceiverStatus(statusClient, *receiverURL, m.SessionID)
		if statusErr != nil {
			log.Fatalf("receiver resume reconciliation failed: %v", statusErr)
		}
		validStatus := transfercrypto.VerifyStatusSignature(secretBytes, recovered.AuthFields(), recovered.Signature)
		if !validStatus || recovered.SessionID != m.SessionID || recovered.ManifestDigest != manifest.IdentityDigest(m) || recovered.TotalChunks != m.TotalChunks || recovered.ExpectedFinalFileHash != m.FinalFileHash || recovered.Lifecycle == "expired" || recovered.ExpiresAt.IsZero() || time.Now().After(recovered.ExpiresAt) {
			log.Fatal("receiver resume status authentication, manifest identity, or lifecycle validation failed")
		}
		reconciled := recovered.VerifiedChunks
		if recovered.Version >= 3 {
			reconciled = recovered.SatisfiedChunks
		}
		if recovered.FinalFileVerified && (len(reconciled) != m.TotalChunks || recovered.ActualFinalFileHash != m.FinalFileHash || recovered.Lifecycle != "completed") {
			log.Fatal("receiver resume completion attestation is inconsistent")
		}
		if err := state.ReconcileReceiverSnapshot(reconciled, time.Now().UTC()); err != nil {
			log.Fatal(err)
		}
		if err := state.GrantResumeAttempts(*maxAttempts); err != nil {
			log.Fatal(err)
		}
		state.FinalFileVerified = recovered.FinalFileVerified
		checkpointMetadata.ExpiresAt = recovered.ExpiresAt
		_ = recorder.Emit(transfermetrics.Event{Type: "session_resumed", SessionID: m.SessionID, Status: recovered.Lifecycle, Metrics: map[string]any{"manifest_digest": recovered.ManifestDigest, "verified_chunks": len(recovered.VerifiedChunks)}})
	}
	state.Inventory = trustedInventory
	state.ConfigurePlacement(m)
	for index, chunk := range m.Chunks {
		state.Chunks[index].ExpectedSize = chunk.Size
	}
	persistCheckpoint := func() {
		if state.TerminalCount() == m.TotalChunks {
			checkpointMetadata.Lifecycle = "completed"
		}
		if err := scheduler.SaveCheckpointWithMetadata(*checkpointPath, m.FileID, m.SessionID, state, checkpointMetadata); err != nil {
			log.Fatal(err)
		}
		_ = recorder.Emit(transfermetrics.Event{Type: "checkpoint_saved", SessionID: m.SessionID, Status: checkpointMetadata.Lifecycle, Metrics: map[string]any{"manifest_digest": checkpointMetadata.ManifestDigest, "terminal_chunks": state.TerminalCount(), "expires_at": checkpointMetadata.ExpiresAt}})
	}
	if err := state.SetPolicy(schedulerPolicyForMode(*schedulingMode)); err != nil {
		log.Fatal(err)
	}
	state.EvidenceKeyring = agentPublicKeyring
	state.ReceiverEvidenceKeyring, err = identity.Load(*receiverEvidenceKeyringPath)
	if err != nil {
		log.Fatal("invalid Receiver evidence keyring")
	}
	if err = state.ValidateEvidencePath(m, *requireAgentSignatures); err != nil {
		log.Fatal(err)
	}
	_ = recorder.Emit(transfermetrics.Event{Type: "provenance_policy", Metrics: state.EvidenceMetadata()})
	log.Printf("effective evidence policy: %v", state.EvidenceMetadata())
	if !state.IsProvenancePolicy() {
		log.Print("WARNING: legacy attribution active; receipt rejection does not establish Agent content provenance. Use an explicit provenance-v2 configuration for new secure experiments.")
	}
	reloadContext, stopReload := context.WithCancel(context.Background())
	defer stopReload()
	agentKeyringChanges := make(chan reload.FileChange, 8)
	if agentPublicKeyring != nil && *agentKeyringReloadInterval > 0 {
		go reload.WatchFile(reloadContext, *agentPublicKeyringPath, *agentKeyringReloadInterval, agentKeyringChanges)
	}
	inventoryChanges := make(chan reload.FileChange, 8)
	if trustedInventory != nil && *inventoryReloadInterval > 0 {
		go reload.WatchFile(reloadContext, *agentInventoryPath, *inventoryReloadInterval, inventoryChanges)
	}
	log.Printf("scheduler policy_version=%s config_digest=%s mode=%s", state.Config.PolicyVersion, state.Config.Digest(), *schedulingMode)
	_ = recorder.Emit(transfermetrics.Event{Type: "session_lifecycle", SessionID: m.SessionID, Status: checkpointMetadata.Lifecycle, Reason: "coordinator_started", Metrics: map[string]any{"manifest_digest": checkpointMetadata.ManifestDigest, "resume": *resume, "expires_at": checkpointMetadata.ExpiresAt}})
	if agentPublicKeyring != nil {
		for _, record := range agentPublicKeyring.Records() {
			_ = recorder.Emit(transfermetrics.Event{Type: "agent_key_lifecycle", AgentID: record.AgentID, Status: string(record.Status), Reason: "keyring_loaded", Metrics: map[string]any{"key_id": record.KeyID, "activated_at": record.ActivatedAt, "expires_at": record.ExpiresAt}})
		}
	}
	results := make(chan protocol.ChunkResult, m.TotalChunks*2)
	heartbeats := make(chan protocol.AgentHeartbeat, 32)
	resultHandler := func(msg *nats.Msg) {
		if preflight.IsProbeMessage(msg.Data) {
			if *useJetStream {
				_ = msg.Ack()
			}
			return
		}
		if isProvenanceMode(*schedulingMode) && len(msg.Data) > 65536 {
			_ = recorder.Emit(transfermetrics.Event{Type: "unattributed_result_rejection", Reason: "oversized_message", Metrics: map[string]any{"attribution": "unknown"}})
			if *useJetStream {
				_ = msg.Term()
			}
			return
		}
		var result protocol.ChunkResult
		if err := json.Unmarshal(msg.Data, &result); err != nil {
			if isProvenanceMode(*schedulingMode) {
				_ = recorder.Emit(transfermetrics.Event{Type: "unattributed_result_rejection", Reason: "malformed_json", Metrics: map[string]any{"attribution": "unknown", "payload_bytes": len(msg.Data)}})
			}
			log.Printf("invalid result: %v", err)
			if *useJetStream {
				payload, _ := json.Marshal(map[string]any{"timestamp": time.Now().UTC(), "reason": "invalid_result_json", "subject": msg.Subject, "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(msg.Data)), "payload_bytes": len(msg.Data)})
				_ = natsutil.PublishWithID(nc, js, true, protocol.SubjectDeadLetter, fmt.Sprintf("dlq:result:%d", time.Now().UnixNano()), payload)
				_ = msg.Term()
			}
			return
		}
		if result.SessionID != m.SessionID || result.FileID != m.FileID {
			if isProvenanceMode(*schedulingMode) {
				_ = recorder.Emit(transfermetrics.Event{Type: "unattributed_result_rejection", Reason: "wrong_active_session", Metrics: map[string]any{"attribution": "unknown"}})
			}
			if *useJetStream {
				_ = msg.Ack()
			}
			return
		}
		if err := verifyAgentResultIdentity(agentPublicKeyring, agentReplay, result, m, *requireAgentSignatures, time.Now().UTC()); err != nil {
			if isProvenanceMode(*schedulingMode) {
				_ = recorder.Emit(transfermetrics.Event{Type: "unattributed_result_rejection", Reason: "identity_verification_failed", Metrics: map[string]any{"attribution": "unknown"}})
				if *useJetStream {
					_ = msg.Ack()
				}
				return
			}
			log.Printf("rejected Agent result identity agent=%s chunk=%d reason=%v", result.AgentID, result.ChunkIndex, err)
			_ = recorder.Emit(transfermetrics.Event{Type: "agent_identity_rejection", SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "rejected", Reason: err.Error()})
			if *useJetStream {
				_ = msg.Ack()
			}
			return
		}
		if err := verifyResultCapability(capabilityVerifier, result, m, *requireCapabilities, time.Now().UTC()); err != nil {
			log.Printf("rejected Agent result capability agent=%s chunk=%d reason=%v", result.AgentID, result.ChunkIndex, err)
			_ = recorder.Emit(transfermetrics.Event{Type: "capability_rejection", SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "rejected", Reason: err.Error()})
			if *useJetStream {
				_ = msg.Ack()
			}
			return
		}
		results <- result
		if *useJetStream {
			_ = msg.AckSync()
		}
	}
	var sub *nats.Subscription
	if *useJetStream {
		durable := "coordinator-results-" + protocol.SanitizeAgentID(m.SessionID)
		sub, err = js.Subscribe(protocol.SubjectChunkResults, resultHandler, nats.Durable(durable), nats.ManualAck(), nats.AckExplicit(), nats.DeliverNew())
	} else {
		sub, err = nc.Subscribe(protocol.SubjectChunkResults, resultHandler)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer sub.Unsubscribe()
	heartbeatSub, err := nc.Subscribe(protocol.SubjectAgentHeartbeat, func(msg *nats.Msg) {
		var heartbeat protocol.AgentHeartbeat
		if err := json.Unmarshal(msg.Data, &heartbeat); err != nil {
			log.Printf("invalid heartbeat: %v", err)
			return
		}
		if err := verifyAgentHeartbeatIdentity(agentPublicKeyring, agentReplay, heartbeat, *requireAgentSignatures, time.Now().UTC()); err != nil {
			log.Printf("rejected heartbeat agent=%s reason=%v", heartbeat.AgentID, err)
			return
		}
		key, known := heartbeatKeyring[heartbeat.AgentID]
		if known && !transfercrypto.VerifyHeartbeat(key, heartbeat) {
			log.Printf("rejected heartbeat agent=%s reason=invalid_signature", heartbeat.AgentID)
			return
		}
		if *requireAuthenticatedHeartbeats && (!known || !transfercrypto.VerifyHeartbeat(key, heartbeat)) {
			log.Printf("rejected heartbeat agent=%s reason=authentication_required", heartbeat.AgentID)
			return
		}
		if heartbeat.Timestamp.IsZero() || time.Since(heartbeat.Timestamp) > 2*(*agentHeartbeatTTL) || time.Until(heartbeat.Timestamp) > *agentHeartbeatTTL {
			log.Printf("rejected heartbeat agent=%s reason=timestamp_out_of_window", heartbeat.AgentID)
			return
		}
		heartbeats <- heartbeat
	})
	if err != nil {
		log.Fatal(err)
	}
	defer heartbeatSub.Unsubscribe()
	if err := nc.Flush(); err != nil {
		log.Fatal(err)
	}
	if modeUsesTargeting(*schedulingMode) {
		waitForInitialHeartbeat(heartbeats, state, *initialAgentWait)
	}
	log.Printf("scheduling mode=%s", *schedulingMode)

	ticker := time.NewTicker(*tick)
	defer ticker.Stop()
	var lastSchedulerWait time.Time
	for state.TerminalCount() < m.TotalChunks {
		now := time.Now()
		drainAgentKeyringReloads(agentKeyringChanges, agentPublicKeyring, state, recorder)
		drainInventoryReloads(inventoryChanges, state, inventorySecret, recorder)
		enforceExpiredAgentKeys(agentPublicKeyring, state, now, recorder)
		drainHeartbeats(heartbeats, state)
		quarantinedBefore := quarantinedAgents(state)
		var expired []transfermetrics.Event
		for _, chunk := range state.Chunks {
			if chunk.State == scheduler.StateInProgress && !now.Before(chunk.LeaseDeadline) {
				expired = append(expired, transfermetrics.Event{Type: "timeout", SessionID: m.SessionID, ChunkIndex: chunk.Index, Attempt: chunk.Attempt, AgentID: chunk.AssignedAgent, Status: "requeued", Reason: "lease_timeout", Bytes: chunk.ExpectedSize})
			}
		}
		dueTasks := state.DueTasks(now)
		if m.StorageProfile == manifest.StorageProfileErasureCoded {
			dueTasks = selectErasureDueTasks(m, state, dueTasks)
		}
		for _, event := range expired {
			_ = recorder.Emit(event)
		}
		if len(expired) > 0 {
			persistCheckpoint()
		}
		logNewQuarantines(state, quarantinedBefore, "scheduler_update")
		for _, chunkIndex := range dueTasks {
			if *maxInFlight > 0 && activeChunkLeases(state) >= *maxInFlight {
				break
			}
			logWait := now.Sub(lastSchedulerWait) >= time.Second
			published, waited, err := publishTask(nc, js, *useJetStream, recorder, state, m, secretBytes, capabilityIssuer, chunkIndex, *senderURL, *receiverURL, now, *agentHeartbeatTTL, *schedulingMode, *strictTargeting, logWait)
			if err != nil {
				log.Fatal(err)
			}
			if waited && logWait {
				lastSchedulerWait = now
			}
			if published {
				persistCheckpoint()
			}
		}

		select {
		case change := <-agentKeyringChanges:
			applyAgentKeyringReload(change, agentPublicKeyring, state, recorder)
		case change := <-inventoryChanges:
			applyInventoryReload(change, state, inventorySecret, recorder)
		case heartbeat := <-heartbeats:
			registerHeartbeat(state, heartbeat)
		case result := <-results:
			wasQuarantined := false
			if stats, ok := state.Agents[result.AgentID]; ok {
				wasQuarantined = stats.Quarantined
			}
			transitionCount := 0
			if stats := state.Agents[result.AgentID]; stats != nil {
				transitionCount = len(stats.Transitions)
			}
			applyErr := state.ApplyVerifiedResult(result, m, secretBytes, time.Now())
			if state.IsProvenancePolicy() {
				_ = recorder.Emit(transfermetrics.Event{Type: "result_provenance", SessionID: m.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: state.LastResultProvenance.AgentID, Reason: state.LastResultProvenance.Classification, Metrics: map[string]any{"provenance": state.LastResultProvenance}})
				if applyErr != nil || state.LastResultProvenance.AgentID == "" {
					persistCheckpoint()
					continue
				}
				result.ReceiverReason = state.LastResultProvenance.Classification
				result.TraceID = fmt.Sprintf("%s-%d-%d", m.SessionID, result.ChunkIndex, result.Attempt)
			}
			if invariantErr := state.ValidateInvariants(m); invariantErr != nil {
				log.Fatalf("runtime invariant violation: %v", invariantErr)
			}
			observability.Add("coordinator_results_total", 1)
			eventStatus := string(result.Status)
			eventReason := result.ReceiverReason
			if applyErr != nil {
				eventStatus = "ignored"
				eventReason = applyErr.Error()
				log.Printf("STALE/FAILED result ignored chunk=%d agent=%s attempt=%d err=%v",
					result.ChunkIndex, result.AgentID, result.Attempt, applyErr)
			} else {
				log.Printf("RESULT status=%s chunk=%d agent=%s attempt=%d receipt=verified",
					result.Status, result.ChunkIndex, result.AgentID, result.Attempt)
			}
			var resultBytes int64
			if result.ChunkIndex >= 0 && result.ChunkIndex < len(m.Chunks) {
				resultBytes = m.Chunks[result.ChunkIndex].Size
			}
			assignmentID := fmt.Sprintf("task:%s:%s:%d:%d", result.FileID, result.SessionID, result.ChunkIndex, result.Attempt)
			receiptID := ""
			if result.Receipt != nil {
				receiptID = fmt.Sprintf("%x", sha256.Sum256([]byte(result.Receipt.Signature)))
			}
			groundTruth := ""
			if stats := state.Agents[result.AgentID]; stats != nil {
				groundTruth = stats.GroundTruth
			}
			_ = recorder.Emit(transfermetrics.Event{Type: "result", TraceID: result.TraceID, FileID: result.FileID, FileVersion: m.FileVersion, AssignmentID: assignmentID, ReceiptID: receiptID, GroundTruth: groundTruth, SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: eventStatus, Reason: eventReason, DurationMS: result.DurationMS, Bytes: resultBytes})
			if stats := state.Agents[result.AgentID]; stats != nil && len(stats.Transitions) > transitionCount {
				for _, transition := range stats.Transitions[transitionCount:] {
					_ = recorder.Emit(transfermetrics.Event{Timestamp: transition.Timestamp, Type: "agent_state_transition", TraceID: result.TraceID, FileID: result.FileID, FileVersion: m.FileVersion, AssignmentID: assignmentID, ReceiptID: receiptID, GroundTruth: stats.GroundTruth, SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: string(transition.To), Reason: transition.Reason, Metrics: map[string]any{"from": transition.From, "to": transition.To, "evidence_id": transition.Evidence, "security_trust": stats.SecurityTrust, "operational_reliability": stats.OperationalReliability, "performance_score": stats.PerformanceScore, "security_failure_density": stats.SecurityFailureDensity, "security_suspicion_score": stats.SecuritySuspicionScore, "shared_network_degraded": state.SharedNetworkDegraded, "network_failure_rate": state.NetworkFailureRate}})
				}
			}
			if stats, ok := state.Agents[result.AgentID]; ok && !wasQuarantined && stats.Quarantined {
				log.Printf("QUARANTINE agent=%s reason=reliability_penalty penalty=%d", result.AgentID, stats.ReliabilityPenalty)
				_ = recorder.Emit(transfermetrics.Event{Type: "quarantine", SessionID: m.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "quarantined", Reason: result.ReceiverReason, Metrics: map[string]any{"penalty": stats.ReliabilityPenalty, "until": stats.QuarantinedUntil}})
			}
			persistCheckpoint()
			completed, rejected, failed := state.Counts()
			log.Printf("progress completed=%d rejected=%d failed=%d stale=%d timeouts=%d requeues=%d total=%d",
				completed, rejected, failed, state.StaleResults, state.Timeouts, state.Requeues, m.TotalChunks)
		case <-ticker.C:
		}
	}

	completed, rejected, failed := state.Counts()
	persistCheckpoint()
	if err := state.ValidateInvariants(m); err != nil {
		log.Fatalf("RUNTIME_INVARIANT_FAILED before final verification: %v", err)
	}
	finalStatus, finalErr := fetchReceiverStatus(statusClient, *receiverURL, m.SessionID)
	statusSignatureValid := finalErr == nil && transfercrypto.VerifyStatusSignature(secretBytes, finalStatus.AuthFields(), finalStatus.Signature)
	finalVerified := statusSignatureValid && finalStatus.ManifestDigest == manifest.IdentityDigest(m) && finalStatus.FinalFileVerified && finalStatus.ActualFinalFileHash == m.FinalFileHash
	state.FinalFileVerified = finalVerified
	if invariantErr := state.ValidateInvariants(m); invariantErr != nil {
		log.Fatalf("runtime invariant violation after final verification: %v", invariantErr)
	}
	if err := state.ValidateInvariants(m); err != nil {
		log.Fatalf("RUNTIME_INVARIANT_FAILED after final verification: %v", err)
	}
	persistCheckpoint()
	log.Printf("summary total=%d completed=%d rejected=%d failed=%d stale=%d timeouts=%d unattributed_timeouts=%d requeues=%d max_attempt_failures=%d final_hash_verified=%t",
		m.TotalChunks, completed, rejected, failed, state.StaleResults, state.Timeouts, state.UnattributedTimeouts, state.Requeues, state.MaxAttemptFailures, finalVerified)
	for agentID, stats := range state.Agents {
		log.Printf("agent summary agent=%s state=%s assigned=%d completed=%d rejected=%d failed=%d timeout=%d stale=%d avg_duration_ms=%d penalty=%d suspicious=%t quarantined=%t hash_mismatch=%d metadata_mismatch=%d replay_mismatch=%d invalid_receipt=%d verified_throughput_mbps=%.3f security_trust=%.3f operational_reliability=%.3f performance_score=%.3f",
			agentID, stats.AgentState, stats.Assigned, stats.Completed, stats.Rejected, stats.Failed, stats.Timeout, stats.Stale, stats.AverageDuration, stats.ReliabilityPenalty, stats.Suspicious, stats.Quarantined, stats.HashMismatches, stats.MetadataMismatches, stats.ReplayMismatches, stats.InvalidReceipts, stats.VerifiedThroughput, stats.SecurityTrust, stats.OperationalReliability, stats.PerformanceScore)
	}
	if !finalVerified {
		log.Fatalf("FINAL_VERIFY_FAILED session=%s expected=%s actual=%s err=%v", m.SessionID, m.FinalFileHash, finalStatus.ActualFinalFileHash, finalErr)
	}
	log.Printf("FINAL_VERIFY_OK session=%s blake3=%s", m.SessionID, finalStatus.ActualFinalFileHash)
	verifiedErasureShards := 0
	reconstructedErasureGroups := 0
	for _, group := range finalStatus.ErasureGroups {
		verifiedErasureShards += group.VerifiedShards
		if group.Reconstructed {
			reconstructedErasureGroups++
		}
	}
	_ = recorder.Emit(transfermetrics.Event{Type: "final", SessionID: m.SessionID, Status: "verified", Bytes: m.TotalFileSize, Metrics: map[string]any{
		"blake3":                             finalStatus.ActualFinalFileHash,
		"receiver_crypto_timing_complete":    finalStatus.Version >= 5 && finalStatus.CryptoTimingComplete,
		"receiver_crypto_timing_scope":       "v2_chunk_payload_blake3_chunk_hmac_final_blake3_excludes_io",
		"receiver_chunk_hash_nanoseconds":    finalStatus.ChunkHashNS,
		"receiver_chunk_auth_nanoseconds":    finalStatus.ChunkAuthNS,
		"receiver_final_hash_nanoseconds":    finalStatus.FinalHashNS,
		"original_assignments":               state.OriginalAssignments,
		"retry_attempts":                     state.RetryAttempts,
		"unique_chunks_retried":              len(state.UniqueChunksRetried),
		"duplicate_retry_attempts_prevented": state.DuplicateRetriesPrevented,
		"cooldown_activations":               state.CooldownActivations,
		"correlated_degradation_detections":  state.CorrelatedDegradationDetections,
		"late_results_received":              state.LateResultsReceived,
		"late_results_accepted":              state.LateResultsAccepted,
		"late_results_rejected":              state.LateResultsRejected,
		"agent_eligibility_recoveries":       state.EligibilityRecoveries,
		"verified_erasure_shards_used":       verifiedErasureShards,
		"reconstructed_erasure_groups":       reconstructedErasureGroups,
		"total_erasure_groups":               len(finalStatus.ErasureGroups),
	}})
}

func activeChunkLeases(state *scheduler.State) int {
	active := 0
	for _, chunk := range state.Chunks {
		if chunk.State == scheduler.StateInProgress {
			active++
		}
	}
	return active
}

func validateCheckpointChunkSet(state *scheduler.State, total int) error {
	if state == nil || state.Chunks == nil || len(state.Chunks) != total {
		return fmt.Errorf("checkpoint chunk set does not match manifest")
	}
	for index := 0; index < total; index++ {
		if chunk := state.Chunks[index]; chunk == nil || chunk.Index != index {
			return fmt.Errorf("checkpoint chunk index %d does not match manifest", index)
		}
	}
	return nil
}

func applyAgentConcurrencyOverride(config *scheduler.Config, value int, explicit bool) error {
	if value < 0 {
		return fmt.Errorf("Agent concurrency must be non-negative")
	}
	if !explicit {
		return nil
	}
	if value == 0 {
		config.MaxInFlightPerAgent = int(^uint(0) >> 1)
	} else {
		config.MaxInFlightPerAgent = value
	}
	return nil
}

func drainAgentKeyringReloads(changes <-chan reload.FileChange, ring *identity.Keyring, state *scheduler.State, recorder *transfermetrics.Recorder) {
	for {
		select {
		case change := <-changes:
			applyAgentKeyringReload(change, ring, state, recorder)
		default:
			return
		}
	}
}

func applyAgentKeyringReload(change reload.FileChange, ring *identity.Keyring, state *scheduler.State, recorder *transfermetrics.Recorder) {
	now := time.Now().UTC()
	candidate, err := identity.Load(change.Path)
	if err != nil {
		_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "trusted_keyring_reload", Status: "rejected", Reason: err.Error(), Metrics: map[string]any{"kind": "agent-ed25519", "candidate_file_digest": change.Digest}})
		return
	}
	revoked := ring.RevokedAgentsCompared(candidate, now)
	generation, digest := candidate.Metadata()
	if err := ring.Replace(candidate); err != nil {
		_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "trusted_keyring_reload", Status: "rejected", Reason: err.Error(), Metrics: map[string]any{"kind": "agent-ed25519", "generation": generation, "candidate_digest": digest, "candidate_file_digest": change.Digest}})
		return
	}
	for _, agentID := range ring.AuthorizedAgents(now) {
		state.AuthorizeAgent(agentID)
	}
	for _, agentID := range revoked {
		released := state.RevokeAgent(agentID, now)
		_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "agent_revocation_enforced", AgentID: agentID, Status: "revoked", Reason: "trusted_keyring_live_reload", Metrics: map[string]any{"released_assignments": released, "generation": generation, "keyring_digest": digest}})
	}
	_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "trusted_keyring_reload", Status: "accepted", Reason: "atomic_snapshot_replaced", Metrics: map[string]any{"kind": "agent-ed25519", "generation": generation, "keyring_digest": digest, "candidate_file_digest": change.Digest, "revoked_agents": revoked}})
}

func drainInventoryReloads(changes <-chan reload.FileChange, state *scheduler.State, secret []byte, recorder *transfermetrics.Recorder) {
	for {
		select {
		case change := <-changes:
			applyInventoryReload(change, state, secret, recorder)
		default:
			return
		}
	}
}

func applyInventoryReload(change reload.FileChange, state *scheduler.State, secret []byte, recorder *transfermetrics.Recorder) {
	now := time.Now().UTC()
	candidate, err := scheduler.LoadTrustedInventory(change.Path, secret)
	if err == nil && state.Inventory != nil {
		err = state.Inventory.Replace(candidate)
	}
	status, reason := "accepted", "atomic_snapshot_replaced"
	if err != nil {
		status, reason = "rejected", err.Error()
	}
	generation, digest := uint64(0), ""
	if candidate != nil {
		generation, digest = candidate.Metadata()
	}
	_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "trusted_inventory_reload", Status: status, Reason: reason, Metrics: map[string]any{"generation": generation, "inventory_digest": digest, "candidate_file_digest": change.Digest}})
}

func enforceExpiredAgentKeys(ring *identity.Keyring, state *scheduler.State, now time.Time, recorder *transfermetrics.Recorder) {
	if ring == nil {
		return
	}
	for agentID, stats := range state.Agents {
		if stats.Revoked || stats.AgentKeyID == "" {
			continue
		}
		if err := ring.CurrentlyAuthorized(agentID, stats.AgentKeyID, now); err != nil {
			released := state.RevokeAgent(agentID, now)
			_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "agent_revocation_enforced", AgentID: agentID, Status: "revoked", Reason: err.Error(), Metrics: map[string]any{"released_assignments": released, "transition": "expiry_or_revocation"}})
		}
	}
}

func writeNewDataKey(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create new data key without overwriting existing key: %w", err)
	}
	remove := true
	defer func() {
		_ = f.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.WriteString(transfercrypto.EncodeKey(key) + "\n"); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	remove = false
	return nil
}

func fetchReceiverStatus(client *http.Client, receiverURL, sessionID string) (receiver.SessionStatus, error) {
	endpoint, err := url.Parse(receiverURL)
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	endpoint.Path = "/status"
	query := endpoint.Query()
	query.Set("session_id", sessionID)
	endpoint.RawQuery = query.Encode()
	resp, err := client.Get(endpoint.String())
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return receiver.SessionStatus{}, fmt.Errorf("receiver status returned HTTP %d", resp.StatusCode)
	}
	var status receiver.SessionStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return receiver.SessionStatus{}, err
	}
	return status, nil
}

func quarantinedAgents(state *scheduler.State) map[string]bool {
	agents := make(map[string]bool, len(state.Agents))
	for agentID, stats := range state.Agents {
		agents[agentID] = stats.Quarantined
	}
	return agents
}

func logNewQuarantines(state *scheduler.State, before map[string]bool, reason string) {
	for agentID, stats := range state.Agents {
		if !before[agentID] && stats.Quarantined {
			log.Printf("QUARANTINE agent=%s reason=%s penalty=%d", agentID, reason, stats.ReliabilityPenalty)
		}
	}
}

func validateSchedulingMode(mode string) error {
	switch mode {
	case schedulingModeVerificationDriven, schedulingModeVerificationFixed, schedulingModeDualTrustAdaptive, schedulingModeDualTrustRepeat3, schedulingModeProvenance, schedulingModeProvenanceV2, schedulingModePerformanceOnly, schedulingModeVerificationOnly, schedulingModeAdaptiveTargeted, schedulingModeBaselineShared:
		return nil
	default:
		return fmt.Errorf("invalid -mode %q; expected %s, %s, or %s", mode, schedulingModeVerificationDriven, schedulingModePerformanceOnly, schedulingModeVerificationOnly)
	}
}

func schedulerPolicyForMode(mode string) scheduler.Policy {
	switch mode {
	case schedulingModeProvenanceV2:
		return scheduler.PolicyDualTrustProvenanceV2
	case schedulingModeProvenance:
		return scheduler.PolicyDualTrustProvenance
	case schedulingModePerformanceOnly, schedulingModeBaselineShared:
		return scheduler.PolicyPerformanceOnly
	case schedulingModeVerificationOnly:
		return scheduler.PolicyVerificationOnly
	case schedulingModeDualTrustAdaptive:
		return scheduler.PolicyDualTrustAdaptive
	case schedulingModeDualTrustRepeat3:
		return scheduler.PolicyDualTrustRepeat3
	default:
		return scheduler.PolicyVerificationDrivenFixed
	}
}

func isProvenanceMode(mode string) bool {
	return mode == schedulingModeProvenance || mode == schedulingModeProvenanceV2
}

func modeUsesTargeting(mode string) bool {
	return mode != schedulingModeBaselineShared
}

func publishTask(nc *nats.Conn, js nats.JetStreamContext, durable bool, recorder *transfermetrics.Recorder, state *scheduler.State, m *manifest.Manifest, secret []byte, issuer *capability.Issuer, chunkIndex int, senderURL, receiverURL string, now time.Time, heartbeatTTL time.Duration, mode string, strictTargeting, logWait bool) (published, waited bool, err error) {
	decisionStarted := time.Now()
	targetAgent, reason, targeted := selectPublicationTarget(state, chunkIndex, now, heartbeatTTL, mode)
	if strictTargeting && modeUsesTargeting(mode) && (!targeted || reason == "fallback_no_healthy_agent") {
		if logWait {
			log.Printf("WAIT chunk=%d reason=%s strict_targeting=true", chunkIndex, reason)
			_ = recorder.Emit(transfermetrics.Event{Type: "scheduler_wait", SessionID: m.SessionID, ChunkIndex: chunkIndex, Reason: reason, Bytes: m.Chunks[chunkIndex].Size})
		}
		return false, true, nil
	}
	attempt, ok := state.MarkPublishedTo(chunkIndex, targetAgent, now)
	if !ok {
		return false, false, nil
	}
	chunk := m.Chunks[chunkIndex]
	task := protocol.ChunkTask{
		TraceID:        fmt.Sprintf("%s-%d-%d", m.SessionID, chunkIndex, attempt),
		FileID:         m.FileID,
		FileVersion:    m.FileVersion,
		SessionID:      m.SessionID,
		ManifestID:     m.ManifestID,
		ManifestDigest: manifest.IdentityDigest(m),
		Attempt:        attempt,
		SenderURL:      senderURL,
		ReceiverURL:    receiverURL,
		AgentHint:      targetAgent,
		Chunk:          chunk,
	}
	task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: task.FileID, FileVersion: task.FileVersion, SessionID: task.SessionID, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, AssignedAgent: task.AgentHint})
	if state.Policy == scheduler.PolicyDualTrustProvenanceV2 {
		task.EvidenceProtocol = 2
		task.EvidenceDestination = state.Config.EvidenceDestination
	}
	messageID := fmt.Sprintf("task:%s:%s:%d:%d", task.FileID, task.SessionID, task.Chunk.Index, task.Attempt)
	if issuer != nil && targetAgent != "" {
		stats := state.Agents[targetAgent]
		if stats == nil || stats.AgentKeyID == "" {
			return false, false, fmt.Errorf("target Agent %s has no authenticated key ID for capability", targetAgent)
		}
		profile := m.StorageProfile
		if profile == "" {
			profile = manifest.StorageProfileReplicated
		}
		ctx := capability.Context{AgentID: targetAgent, AgentKeyID: stats.AgentKeyID, SessionID: m.SessionID, ManifestDigest: task.ManifestDigest, StorageProfile: profile, GroupID: chunk.GroupID, ChunkIndex: chunk.Index, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, AssignmentID: messageID, Attempt: attempt}
		token, issueErr := issuer.Issue(ctx, []string{capability.OperationFetch, capability.OperationDeliver, capability.OperationPublishResult}, now)
		if issueErr != nil {
			return false, false, issueErr
		}
		task.CapabilityToken = token
	}
	if schedulerPolicyForMode(mode) != scheduler.PolicyPerformanceOnly {
		task.AvoidAgents = state.AvoidAgents(chunkIndex)
	}
	data, err := json.Marshal(task)
	if err != nil {
		return false, false, err
	}
	subject := publicationSubject(targetAgent, targeted)
	if err := natsutil.PublishWithID(nc, js, durable, subject, messageID, data); err != nil {
		return false, false, err
	}
	observability.Add("coordinator_assignments_total", 1)
	if err := nc.Flush(); err != nil {
		return false, false, err
	}
	log.Printf("ASSIGN chunk=%d attempt=%d target=%s subject=%s avoid=%v reason=%s deadline=%s",
		chunk.Index, attempt, targetAgent, subject, task.AvoidAgents, reason, state.Chunks[chunkIndex].LeaseDeadline.Format(time.RFC3339Nano))
	decision := state.DecisionFor(targetAgent)
	trace := state.LastDecisionTrace
	trace.SelectedAgent = targetAgent
	trace.Reason = reason
	_ = recorder.Emit(transfermetrics.Event{Type: "assignment", TraceID: task.TraceID, FileID: m.FileID, FileVersion: m.FileVersion, AssignmentID: messageID, SessionID: m.SessionID, ChunkIndex: chunk.Index, Attempt: attempt, AgentID: targetAgent, Reason: reason, Bytes: chunk.Size, Metrics: map[string]any{"decision": decision, "causal_trace": trace, "scheduler_decision_us": time.Since(decisionStarted).Microseconds()}})
	return true, false, nil
}

func verifyResultCapability(verifier *capability.Verifier, result protocol.ChunkResult, m *manifest.Manifest, strict bool, now time.Time) error {
	if result.CapabilityToken == "" {
		if strict {
			return fmt.Errorf("capability required")
		}
		return nil
	}
	if verifier == nil {
		return fmt.Errorf("capability verifier is not configured")
	}
	if result.ChunkIndex < 0 || result.ChunkIndex >= len(m.Chunks) {
		return fmt.Errorf("capability chunk index out of range")
	}
	chunk := m.Chunks[result.ChunkIndex]
	profile := m.StorageProfile
	if profile == "" {
		profile = manifest.StorageProfileReplicated
	}
	expected := capability.Context{AgentID: result.AgentID, AgentKeyID: result.AgentKeyID, SessionID: result.SessionID, ManifestDigest: result.ManifestDigest, StorageProfile: profile, GroupID: chunk.GroupID, ChunkIndex: result.ChunkIndex, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, AssignmentID: fmt.Sprintf("task:%s:%s:%d:%d", result.FileID, result.SessionID, result.ChunkIndex, result.Attempt), Attempt: result.Attempt}
	_, err := verifier.ValidateAt(result.CapabilityToken, expected, capability.OperationPublishResult, result.CompletedAt, now, true)
	return err
}

func selectPublicationTarget(state *scheduler.State, chunkIndex int, now time.Time, heartbeatTTL time.Duration, mode string) (string, string, bool) {
	if mode == schedulingModeBaselineShared {
		return "", "baseline_shared", false
	}
	return state.SelectAgentForChunk(chunkIndex, state.Chunks[chunkIndex].ExpectedSize, now, heartbeatTTL)
}

func publicationSubject(targetAgent string, targeted bool) string {
	if targeted {
		return protocol.TargetedTaskSubject(targetAgent)
	}
	return protocol.SubjectChunkTasks
}

func selectErasureDueTasks(m *manifest.Manifest, state *scheduler.State, due []int) []int {
	dueSet := make(map[int]bool, len(due))
	for _, index := range due {
		dueSet[index] = true
	}
	selected := make([]int, 0, len(due))
	groupWidth := m.ErasureCoding.DataShards + m.ErasureCoding.ParityShards
	for start := 0; start < len(m.Chunks); start += groupWidth {
		completed, active := 0, 0
		for local := 0; local < groupWidth; local++ {
			record := state.Chunks[start+local]
			if record.State == scheduler.StateCompleted {
				completed++
			} else if record.State == scheduler.StateInProgress {
				active++
			}
		}
		need := m.ErasureCoding.DataShards - completed - active
		if need <= 0 {
			continue
		}
		for _, phase := range []int{0, 1, 2} {
			for local := 0; local < groupWidth && need > 0; local++ {
				index := start + local
				if !dueSet[index] {
					continue
				}
				record := state.Chunks[index]
				isData := local < m.ErasureCoding.DataShards
				matches := phase == 0 && isData && record.Attempt == 0 || phase == 1 && !isData && record.Attempt == 0 || phase == 2 && record.Attempt > 0
				if matches {
					selected = append(selected, index)
					delete(dueSet, index)
					need--
				}
			}
		}
	}
	return selected
}

func waitForInitialHeartbeat(heartbeats <-chan protocol.AgentHeartbeat, state *scheduler.State, maxWait time.Duration) {
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case heartbeat := <-heartbeats:
		registerHeartbeat(state, heartbeat)
		log.Printf("initial agent heartbeat received agent=%s", heartbeat.AgentID)
	case <-timer.C:
		log.Printf("no initial agent heartbeat received within %s; shared queue fallback remains available", maxWait)
	}
}

func drainHeartbeats(heartbeats <-chan protocol.AgentHeartbeat, state *scheduler.State) {
	for {
		select {
		case heartbeat := <-heartbeats:
			registerHeartbeat(state, heartbeat)
		default:
			return
		}
	}
}

func registerHeartbeat(state *scheduler.State, heartbeat protocol.AgentHeartbeat) {
	if heartbeat.AgentID == "" {
		log.Printf("invalid heartbeat: missing agent_id")
		return
	}
	state.RegisterHeartbeat(heartbeat, time.Now())
	stats := state.Agents[heartbeat.AgentID]
	log.Printf("HEARTBEAT agent=%s status=%s suspicious=%t quarantined=%t penalty=%d",
		heartbeat.AgentID, heartbeat.Status, stats.Suspicious, stats.Quarantined, stats.ReliabilityPenalty)
}

func loadOrGenerateManifest(manifestPath, filePath, fileVersion, keyID string, chunkSize int64, secret []byte, manifestOut string) (*manifest.Manifest, error) {
	return loadOrGenerateManifestAdvanced(manifestPath, filePath, fileVersion, keyID, chunkSize, secret, manifestOut, 2, manifest.VerificationFullList, nil)
}

func loadOrGenerateManifestAdvanced(manifestPath, filePath, fileVersion, keyID string, chunkSize int64, secret []byte, manifestOut string, version int, verificationMode string, dataKey []byte) (*manifest.Manifest, error) {
	return loadOrGenerateManifestProfile(manifestPath, filePath, fileVersion, keyID, chunkSize, secret, manifestOut, version, verificationMode, dataKey, manifest.StorageProfileReplicated, erasure.Profile{})
}

func loadOrGenerateManifestProfile(manifestPath, filePath, fileVersion, keyID string, chunkSize int64, secret []byte, manifestOut string, version int, verificationMode string, dataKey []byte, storageProfile string, coding erasure.Profile) (*manifest.Manifest, error) {
	if manifestPath != "" {
		return manifest.Load(manifestPath)
	}
	var m *manifest.Manifest
	var err error
	if version == 2 {
		m, err = manifest.GenerateFromFileWithOptions(context.Background(), filePath, chunkSize, "", fileVersion, keyID, secret)
	} else if version == 3 {
		m, err = manifest.GenerateV3(context.Background(), filePath, chunkSize, "", fileVersion, keyID, secret, manifest.GenerateOptions{VerificationMode: verificationMode, DataKey: dataKey})
	} else if version == 4 && storageProfile == manifest.StorageProfileErasureCoded {
		m, err = manifest.GenerateErasureV4(context.Background(), filePath, chunkSize, "", fileVersion, keyID, secret, dataKey, verificationMode, coding)
	} else {
		return nil, fmt.Errorf("unsupported manifest version %d", version)
	}
	if err != nil {
		return nil, err
	}
	if manifestOut != "" {
		if err := manifest.Save(manifestOut, m); err != nil {
			return nil, err
		}
		log.Printf("manifest saved to %s", manifestOut)
	}
	return m, nil
}

func verifyAgentHeartbeatIdentity(keyring *identity.Keyring, replay *identity.ReplayVerifier, heartbeat protocol.AgentHeartbeat, strict bool, now time.Time) error {
	present := heartbeat.AgentSignature != "" || heartbeat.AgentKeyID != "" || heartbeat.RequestID != ""
	if !present {
		if strict {
			return fmt.Errorf("unsigned legacy heartbeat rejected in strict mode")
		}
		return nil
	}
	if heartbeat.ProtocolVersion < 2 {
		return fmt.Errorf("Agent heartbeat signature downgrade rejected")
	}
	key, err := keyring.PublicKey(heartbeat.AgentID, heartbeat.AgentKeyID, heartbeat.Timestamp)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentHeartbeatSignature(key, heartbeat) {
		return fmt.Errorf("invalid Ed25519 heartbeat signature")
	}
	return replay.ValidateTimestampAndNonce(heartbeat.AgentID, heartbeat.AgentKeyID, heartbeat.RequestID, "heartbeat", heartbeat.Timestamp, now)
}

func verifyAgentResultIdentity(keyring *identity.Keyring, replay *identity.ReplayVerifier, result protocol.ChunkResult, m *manifest.Manifest, strict bool, now time.Time) error {
	present := result.AgentSignature != "" || result.AgentKeyID != "" || result.RequestID != ""
	if !present {
		if strict {
			return fmt.Errorf("unsigned legacy Agent result rejected in strict mode")
		}
		return nil
	}
	if result.ProtocolVersion < 2 {
		return fmt.Errorf("Agent result signature downgrade rejected")
	}
	if result.ManifestID != m.ManifestID || result.ManifestDigest != manifest.IdentityDigest(m) {
		return fmt.Errorf("signed Agent result manifest/session context mismatch")
	}
	key, err := keyring.PublicKey(result.AgentID, result.AgentKeyID, result.CompletedAt)
	if err != nil {
		return err
	}
	if !transfercrypto.VerifyAgentResultSignature(key, result) {
		return fmt.Errorf("invalid Ed25519 Agent result signature")
	}
	return replay.ValidateTimestampAndNonce(result.AgentID, result.AgentKeyID, result.RequestID, result.SessionID, result.CompletedAt, now)
}
