package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/capability"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/preflight"
	"github.com/capstone/secure-transfer/internal/qos"
	receiverstore "github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/capstone/secure-transfer/internal/tlsutil"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "transfer-batch:", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: transfer-batch prepare|serve-sender|serve-receiver|run|status|verify|preflight|versions|rollback [options]")
	}
	command := args[0]
	switch command {
	case "prepare", "serve-sender", "serve-receiver", "run", "status", "verify", "preflight", "versions", "rollback":
	default:
		return fmt.Errorf("unknown command %q", command)
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	state := fs.String("state", "", "local batch state directory")
	secretFile := fs.String("secret-file", "", "HMAC secret file; TRANSFER_SECRET is fallback")
	source := fs.String("source-root", "", "trusted local source directory")
	dest := fs.String("dest-root", "", "trusted local destination directory")
	chunkSize := fs.Int64("chunk-size", 1<<20, "v2 chunk size in bytes")
	maxChunkBytes := fs.Int64("max-chunk-bytes", 128<<20, "Receiver maximum payload bytes per chunk")
	maxTransferBytes := fs.Int64("max-transfer-bytes", receiverstore.DefaultMaxTransferBytes, "Receiver maximum plaintext bytes per file")
	maxTemporaryBytes := fs.Int64("max-temporary-bytes", receiverstore.DefaultMaxTemporaryBytes, "Receiver shared staging, shard and upload temporary byte budget")
	maxConcurrentWrites := fs.Int("max-concurrent-writes", receiverstore.DefaultMaxConcurrentWrites, "Receiver shared maximum admitted uploads")
	minFreeDiskBytes := fs.Int64("min-free-disk-bytes", receiverstore.DefaultMinFreeDiskBytes, "Receiver minimum caller-available disk bytes beyond planned writes")
	retention := fs.Duration("retention", 24*time.Hour, "batch/resume validity")
	priority := fs.String("priority", "normal", "default background, normal or urgent task priority")
	weight := fs.Int("weight", 1, "default task scheduling weight")
	taskInFlight := fs.Int("task-inflight", 1, "default maximum simultaneous chunks per file")
	taskRate := fs.Int64("task-rate", 0, "default per-file payload bytes per second, 0 unlimited")
	taskConfig := fs.String("task-config", "", "JSON map of relative file paths to per-file priority/weight/max_inflight/rate_bytes_per_second")
	listen := fs.String("listen", ":9000", "HTTP(S) listen address")
	tlsCert := fs.String("tls-cert", "", "HTTP(S) server certificate")
	tlsKey := fs.String("tls-key", "", "HTTP(S) server key")
	clientCA := fs.String("client-ca", "", "CA for verifying HTTP(S) client certificates")
	requireClientCert := fs.Bool("require-client-cert", false, "require HTTP(S) mTLS client certificates")
	conflict := fs.String("conflict", "fail", "destination policy: fail, replace, skip-verified or incremental (reuse matching; atomically transfer different)")
	rate := fs.Int64("rate", 0, "shared Sender payload byte rate, 0 unlimited; on run use same value for lease budgeting")
	burst := fs.Int64("burst", qos.DefaultBurstBytes, "shared Sender payload token burst in bytes")
	maximum := fs.Int("max-inflight", 8, "shared Coordinator chunk concurrency, 0 unlimited")
	adaptive := fs.Bool("adaptive", false, "adapt shared operational concurrency within configured maximum")
	adaptiveNetwork := fs.Bool("adaptive-network", false, "use verified network feedback within finite authenticated capacity ceilings")
	minInFlight := fs.Int("min-inflight", 1, "minimum adaptive concurrency")
	networkInterval := fs.Duration("network-feedback-interval", 500*time.Millisecond, "verified feedback observation interval")
	networkCooldown := fs.Duration("network-feedback-cooldown", time.Second, "minimum interval between network window changes")
	networkWarmup := fs.Int("network-feedback-warmup", 4, "fresh verified samples before network adaptation")
	selectionStrategy := fs.String("selection-strategy", "", "score (default) or round-robin; security eligibility remains enforced")
	aging := fs.Duration("aging-after", time.Second, "maximum priority wait before fairness admission")
	urgentBurst := fs.Int("urgent-burst", 4, "maximum consecutive urgent grants before another class")
	sender := fs.String("sender", "http://localhost:9000", "Sender base URL")
	receiver := fs.String("receiver", "http://localhost:9001", "Receiver base URL")
	resume := fs.Bool("resume", false, "reuse session identities and reconcile Receiver verified chunks")
	timeout := fs.Duration("timeout", 5*time.Second, "chunk attempt lease")
	tick := fs.Duration("tick", 100*time.Millisecond, "scheduler interval")
	runTimeout := fs.Duration("run-timeout", 5*time.Minute, "batch run deadline, 0 disables")
	attempts := fs.Int("max-attempts", 3, "attempt budget per run; resume preserves monotonic attempt IDs")
	heartbeatTTL := fs.Duration("heartbeat-ttl", 5*time.Second, "Agent heartbeat validity")
	heartbeatKeyring := fs.String("heartbeat-keyring", "", "JSON map of Agent IDs to heartbeat HMAC key-file paths")
	requireHeartbeats := fs.Bool("require-authenticated-heartbeats", false, "reject unsigned, unknown and replayed Agent heartbeats")
	schedulerConfig := fs.String("scheduler-config", "", "versioned scheduler configuration; provenance/placement extensions are rejected")
	natsURL := fs.String("nats", "nats://localhost:4222", "NATS URL")
	natsUser := fs.String("nats-user", "", "NATS username")
	natsPassword := fs.String("nats-password", "", "NATS password; NATS_PASSWORD env fallback")
	natsToken := fs.String("nats-token", "", "NATS token; NATS_TOKEN env fallback")
	natsCreds := fs.String("nats-creds", "", "NATS credentials file")
	natsCA := fs.String("nats-ca", "", "NATS TLS CA")
	natsCert := fs.String("nats-cert", "", "NATS mTLS certificate")
	natsKey := fs.String("nats-key", "", "NATS mTLS key")
	httpCA := fs.String("http-ca", "", "Receiver TLS CA used by Coordinator")
	httpCert := fs.String("http-cert", "", "Coordinator HTTP mTLS certificate")
	httpKey := fs.String("http-key", "", "Coordinator HTTP mTLS key")
	httpServerName := fs.String("http-server-name", "", "Receiver certificate server name")
	version := fs.Int("manifest-version", 2, "file manifest version: 2, 3 or 4")
	encrypted := fs.Bool("encrypt-chunks", false, "encrypt v3/v4 payloads with per-file ephemeral keys")
	envelope := fs.Bool("require-key-envelope", false, "require the signed Receiver-bound X25519 envelope")
	provenance := fs.Bool("require-evidence-provenance-v2", false, "require independently signed content provenance and batch receipt")
	agentSignatures := fs.Bool("require-agent-signatures", false, "require trusted Agent Ed25519 identities")
	capabilities := fs.Bool("require-capabilities", false, "require Agent-bound Coordinator capabilities")
	capabilityTTL := fs.Duration("capability-ttl", time.Minute, "capability validity; cover download, upload and result latency (maximum 5 minutes)")
	verification := fs.String("verification-mode", manifest.VerificationFullList, "full-list or merkle-root")
	profile := fs.String("storage-profile", manifest.StorageProfileReplicated, "replicated or erasure-coded")
	dataShards := fs.Int("data-shards", 2, "v4 erasure data shards per group")
	parityShards := fs.Int("parity-shards", 1, "v4 erasure parity shards per group")
	allowReuse := fs.Bool("allow-incremental-reuse", false, "sign permission to verify and reuse existing plaintext")
	coordinatorID := fs.String("coordinator-id", "", "signed Coordinator identity")
	coordinatorKeyID := fs.String("coordinator-key-id", "", "signed Coordinator Ed25519 key ID")
	coordinatorKeys := fs.String("coordinator-public-keyring", "", "independent trusted Coordinator Ed25519 public keyring")
	coordinatorSigning := fs.String("coordinator-signing-key-file", "", "Coordinator Ed25519 private key for plan/capability signing")
	agentKeys := fs.String("agent-public-keyring", "", "trusted Agent Ed25519 public keyring")
	receiverID := fs.String("receiver-id", "", "signed Receiver identity")
	receiverEvidenceKeyID := fs.String("receiver-evidence-key-id", "", "signed Receiver Ed25519 evidence key ID")
	receiverEvidenceKeys := fs.String("receiver-evidence-public-keyring", "", "independent trusted Receiver Ed25519 evidence public keyring")
	receiverEvidenceSigning := fs.String("receiver-evidence-private-key-file", "", "Receiver Ed25519 private evidence key")
	receiverEnvelopeKeyID := fs.String("receiver-envelope-key-id", "", "signed Receiver X25519 envelope key ID")
	receiverPublicKeys := fs.String("receiver-public-keyring", "", "Receiver X25519 public keyring")
	receiverPrivateKeys := fs.String("receiver-private-keyring", "", "private Receiver X25519 keyring (Receiver only)")
	wrapFile := fs.String("sender-wrap-key-file", "", "private 32-byte Sender recovery wrapping key")
	controlToken := fs.String("control-token-file", "", "independent private console control token (created if absent)")
	preflightRole := fs.String("preflight-role", "coordinator", "preflight role: coordinator, sender, or receiver")
	preflightObserve := fs.Duration("preflight-observe-timeout", 3*time.Second, "authenticated Agent observation window (at most 30s)")
	requirePreflight := fs.Bool("require-preflight", false, "run only after all required preflight checks pass")
	preflightAllowRemote := fs.Bool("preflight-allow-remote", false, "allow configured remote HTTPS preflight peers using mutual TLS; default loopback only")
	historyDirectory := fs.String("history-directory", "", "enable private Receiver history in this directory (disabled by default)")
	historyKeyFile := fs.String("history-key-file", "", "independent Receiver history management key file (at least 32 raw trimmed bytes)")
	historyReceiverID := fs.String("history-receiver-id", "", "stable Receiver identity for legacy history; secure batches use their signed identity")
	historyMaxVersions := fs.Int("history-max-versions", 5, "retained archived versions per file")
	historyMaxBytes := fs.Int64("history-max-bytes", 256<<20, "retained archived bytes per file")
	historyMaxTotalBytes := fs.Int64("history-max-total-bytes", 1<<30, "total private history repository byte budget, including metadata and pending/unrecognized files")
	historyTTL := fs.Duration("history-ttl", 30*24*time.Hour, "retention time for archived history")
	versionTaskID := fs.String("version-task-id", "", "opaque task ID in the current authenticated batch for versions or rollback")
	versionID := fs.String("version-id", "", "archived version ID to restore")
	expectedGeneration := fs.Uint64("expected-generation", 0, "current history generation from a fresh versions listing")
	expectedCurrentHash := fs.String("expected-current-hash", "", "current full BLAKE3 hash from a fresh versions listing")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if command != "prepare" && len(fs.Args()) != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *state == "" {
		return errors.New("--state is required")
	}
	if *preflightRole != "coordinator" && *preflightRole != "sender" && *preflightRole != "receiver" {
		return errors.New("invalid --preflight-role")
	}
	if *preflightObserve <= 0 || *preflightObserve > 30*time.Second {
		return errors.New("preflight observation window must be greater than zero and at most 30s")
	}
	if *requirePreflight && command != "run" {
		return errors.New("--require-preflight is only valid for run")
	}
	if (command == "preflight" || command == "run" && *requirePreflight) && *runTimeout < 0 {
		return errors.New("preflight timeout cannot be negative; use 0 to retain the parent context")
	}
	if *historyDirectory != "" && command != "serve-receiver" && !(command == "preflight" && *preflightRole == "receiver") {
		return errors.New("--history-directory is only valid for serve-receiver or local Receiver preflight")
	}
	if *historyDirectory != "" && *historyKeyFile == "" {
		return errors.New("history requires an independent --history-key-file")
	}
	if command == "versions" || command == "rollback" {
		if *historyKeyFile == "" {
			return errors.New("history command requires an independent --history-key-file")
		}
		if *versionTaskID == "" {
			return errors.New("history command requires --version-task-id from the current authenticated batch")
		}
	}
	if *preflightAllowRemote && (command == "serve-sender" || command == "serve-receiver") && (!*requireClientCert || *tlsCert == "" || *tlsKey == "") {
		return errors.New("remote preflight service requires HTTPS and verified mutual TLS")
	}
	historyConfig := historyCLIConfig{Directory: *historyDirectory, KeyFile: *historyKeyFile, ReceiverID: *historyReceiverID, MaxVersions: *historyMaxVersions, MaxBytes: *historyMaxBytes, MaxTotalBytes: *historyMaxTotalBytes, TTL: *historyTTL, TaskID: *versionTaskID, VersionID: *versionID, ExpectedGeneration: *expectedGeneration, ExpectedCurrentHash: *expectedCurrentHash}
	security := batch.SecurityOptions{}
	var err error
	if security.CoordinatorKeys, err = identity.Load(*coordinatorKeys); err != nil {
		return err
	}
	if security.AgentKeys, err = identity.Load(*agentKeys); err != nil {
		return err
	}
	if security.ReceiverEvidenceKeys, err = identity.Load(*receiverEvidenceKeys); err != nil {
		return err
	}
	if security.ReceiverPublicKeys, err = keyenvelope.LoadPublic(*receiverPublicKeys); err != nil {
		return err
	}
	if security.ReceiverPrivateKeys, err = keyenvelope.LoadPrivate(*receiverPrivateKeys); err != nil {
		return err
	}
	if *coordinatorSigning != "" {
		if security.CoordinatorSigningKey, err = transfercrypto.LoadAgentPrivateKey(*coordinatorSigning); err != nil {
			return err
		}
		defer clear(security.CoordinatorSigningKey)
	}
	if *receiverEvidenceSigning != "" {
		if security.ReceiverSigningKey, err = transfercrypto.LoadAgentPrivateKey(*receiverEvidenceSigning); err != nil {
			return err
		}
		defer clear(security.ReceiverSigningKey)
	}
	if *wrapFile != "" {
		if security.SenderWrapKey, err = transfercrypto.LoadDataKey(*wrapFile); err != nil {
			return err
		}
		defer clear(security.SenderWrapKey)
	}
	if security.CoordinatorKeys != nil && security.AgentKeys != nil {
		security.CapabilityVerifier = capability.NewVerifier(security.CoordinatorKeys, security.AgentKeys, 100000)
	}
	secret, err := configutil.LoadSecret("", *secretFile, "TRANSFER_SECRET")
	if err != nil {
		return err
	}
	// Runtime requirements are checked against the signed plan. A requested
	// extension cannot disappear merely because this command reads an old plan.
	var policy *batch.SecurityPolicy
	if command == "prepare" {
		advanced := *version != 2 || *encrypted || *envelope || *provenance || *agentSignatures || *capabilities || *coordinatorID != "" || *coordinatorKeyID != "" || *receiverID != "" || *receiverEvidenceKeyID != "" || *receiverEnvelopeKeyID != "" || *coordinatorSigning != "" || *allowReuse
		if advanced {
			if *encrypted != *envelope {
				return errors.New("encrypted secure batch requires --encrypt-chunks and --require-key-envelope together")
			}
			policy = &batch.SecurityPolicy{CoordinatorID: *coordinatorID, CoordinatorKeyID: *coordinatorKeyID, ReceiverID: *receiverID, ReceiverEvidenceKeyID: *receiverEvidenceKeyID, ReceiverEnvelopeKeyID: *receiverEnvelopeKeyID, RequireAgentSignatures: *agentSignatures, RequireProvenanceV2: *provenance, RequireCapabilities: *capabilities, AllowIncrementalReuse: *allowReuse}
		}
	} else {
		p, e := batch.Load(*state, secret, security)
		if e != nil {
			return e
		}
		requested := map[string]bool{}
		fs.Visit(func(f *flag.Flag) { requested[f.Name] = true })
		if p.Security == nil && (*coordinatorID != "" || *coordinatorKeyID != "" || *receiverID != "" || *receiverEvidenceKeyID != "" || *receiverEnvelopeKeyID != "" || requested["data-shards"] || requested["parity-shards"]) {
			return errors.New("legacy batch cannot satisfy explicit secure identity or erasure requirements")
		}
		if (*encrypted || *envelope || *provenance || *agentSignatures || *capabilities || *allowReuse) && p.Security == nil {
			return errors.New("legacy batch cannot satisfy advanced security requirements; prepare a signed secure plan")
		}
		if p.Security != nil {
			s := p.Security
			for name, values := range map[string][2]bool{"encrypt-chunks": {*encrypted, s.Encrypted}, "require-key-envelope": {*envelope, s.Encrypted}, "require-evidence-provenance-v2": {*provenance, s.RequireProvenanceV2}, "require-agent-signatures": {*agentSignatures, s.RequireAgentSignatures}, "require-capabilities": {*capabilities, s.RequireCapabilities}, "allow-incremental-reuse": {*allowReuse, s.AllowIncrementalReuse}} {
				if requested[name] && values[0] != values[1] {
					return fmt.Errorf("--%s differs from immutable signed batch policy", name)
				}
			}
			if *coordinatorID != "" && *coordinatorID != s.CoordinatorID || *coordinatorKeyID != "" && *coordinatorKeyID != s.CoordinatorKeyID || *receiverID != "" && *receiverID != s.ReceiverID || *receiverEvidenceKeyID != "" && *receiverEvidenceKeyID != s.ReceiverEvidenceKeyID || *receiverEnvelopeKeyID != "" && *receiverEnvelopeKeyID != s.ReceiverEnvelopeKeyID {
				return errors.New("requested identity differs from immutable signed batch")
			}
			if *encrypted && !s.Encrypted || *envelope && !s.Encrypted || *capabilities && !s.RequireCapabilities || *allowReuse && !s.AllowIncrementalReuse {
				return errors.New("requested security requirement differs from immutable signed batch")
			}
			if requested["manifest-version"] && *version != s.ManifestVersion || requested["storage-profile"] && *profile != s.StorageProfile || requested["verification-mode"] && *verification != s.VerificationMode {
				return errors.New("requested manifest profile differs from immutable signed batch")
			}
			if requested["data-shards"] && *dataShards != s.DataShards || requested["parity-shards"] && *parityShards != s.ParityShards {
				return errors.New("requested erasure parameters differ from immutable signed batch policy")
			}
			if s.RequireCapabilities && (command == "run" || command == "preflight" && *preflightRole == "coordinator") {
				if *capabilityTTL <= 0 || *capabilityTTL > capability.MaxLifetime {
					return errors.New("capability-ttl must be positive and within the protocol maximum")
				}
				if len(security.CoordinatorSigningKey) != 64 {
					if command == "run" {
						return errors.New("capability-bound run requires the Coordinator signing key")
					}
				} else {
					security.CapabilityIssuer = &capability.Issuer{IssuerID: s.CoordinatorID, KeyID: s.CoordinatorKeyID, PrivateKey: security.CoordinatorSigningKey, TTL: *capabilityTTL}
				}
			}
		} else if requested["manifest-version"] && *version != 2 || requested["storage-profile"] && *profile != manifest.StorageProfileReplicated || requested["verification-mode"] && *verification != manifest.VerificationFullList {
			return errors.New("legacy batch cannot satisfy requested manifest profile")
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	qosConfig := qos.Config{MaxInFlight: *maximum, RateBytesPerSecond: *rate, BurstBytes: *burst, AgingAfter: *aging, UrgentBurst: *urgentBurst, Adaptive: *adaptive, AdaptiveNetwork: *adaptiveNetwork, MinInFlight: *minInFlight}
	if *adaptiveNetwork {
		qosConfig.Network = qos.NetworkConfig{Interval: *networkInterval, Cooldown: *networkCooldown, WarmupSamples: *networkWarmup}
	}
	serve := batch.ServeOptions{ReceiverLimits: receiverstore.ResourceLimits{MaxTransferBytes: *maxTransferBytes, MaxTemporaryBytes: *maxTemporaryBytes, MaxConcurrentWrites: *maxConcurrentWrites, MinFreeDiskBytes: *minFreeDiskBytes}, MaxChunkBytes: *maxChunkBytes, StateRoot: *state, Listen: *listen, TLSCert: *tlsCert, TLSKey: *tlsKey, ClientCA: *clientCA, RequireClientCert: *requireClientCert, Conflict: *conflict, QoS: qosConfig, Security: security}
	preflightOptions := func() preflight.Options {
		password, token := *natsPassword, *natsToken
		if password == "" {
			password = os.Getenv("NATS_PASSWORD")
		}
		if token == "" {
			token = os.Getenv("NATS_TOKEN")
		}
		return preflight.Options{Role: "coordinator", StateRoot: *state, SourceRoot: *source, DestinationRoot: *dest, SenderURL: *sender, ReceiverURL: *receiver, Conflict: *conflict, Secret: secret, Security: security, HeartbeatTTL: *heartbeatTTL, ObserveTimeout: *preflightObserve, RequireTaskDone: *controlToken != "", AllowRemoteEndpoints: *preflightAllowRemote, NATS: natsutil.Config{URL: *natsURL, Name: "transfer-batch", User: *natsUser, Password: password, Token: token, Creds: *natsCreds, CA: *natsCA, Cert: *natsCert, Key: *natsKey}}
	}
	switch command {
	case "prepare":
		if *source == "" {
			return errors.New("--source-root is required")
		}
		var tasks map[string]batch.TaskOptions
		if *taskConfig != "" {
			f, err := os.Open(*taskConfig)
			if err != nil {
				return err
			}
			defer f.Close()
			decoder := json.NewDecoder(f)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&tasks); err != nil {
				return err
			}
		}
		p, err := batch.Prepare(ctx, batch.PrepareOptions{SourceRoot: *source, StateRoot: *state, Selected: fs.Args(), ChunkSize: *chunkSize, Retention: *retention, Priority: qos.Priority(*priority), Weight: *weight, MaxInFlight: *taskInFlight, RateBytesPerSecond: *taskRate, Tasks: tasks, ManifestVersion: *version, VerificationMode: *verification, EncryptChunks: *encrypted, StorageProfile: *profile, ErasureProfile: erasure.Profile{DataShards: *dataShards, ParityShards: *parityShards}, Security: security, SecurityPolicy: policy}, secret)
		if err != nil {
			return err
		}
		return printJSON(p)
	case "serve-sender":
		if *source == "" {
			return errors.New("--source-root is required")
		}
		serve.Root = *source
		pf := preflightOptions()
		pf.Role = "sender"
		serve.PreflightHandlerFactory = rolePreflightFactory(pf)
		return batch.ServeSender(ctx, serve, secret)
	case "serve-receiver":
		if *dest == "" {
			return errors.New("--dest-root is required")
		}
		serve.Root = *dest
		if *listen == ":9000" {
			serve.Listen = ":9001"
		}
		history, key, e := historyConfig.open(*state, *dest, secret, security)
		if e != nil {
			return e
		}
		defer clear(key)
		serve.History = history
		pf := preflightOptions()
		pf.Role = "receiver"
		pf.History = history
		pf.HistoryDirectory = *historyDirectory
		serve.PreflightHandlerFactory = rolePreflightFactory(pf)
		return batch.ServeReceiver(ctx, serve, secret)
	case "preflight":
		pf := preflightOptions()
		pf.Role = *preflightRole
		if pf.Role == "sender" && *source == "" {
			return errors.New("local Sender preflight requires --source-root")
		}
		if pf.Role == "receiver" && *dest == "" {
			return errors.New("local Receiver preflight requires --dest-root")
		}
		if pf.Role == "receiver" && *historyDirectory != "" {
			key, e := historyConfig.key(secret)
			if e != nil {
				return e
			}
			clear(key)
			pf.HistoryDirectory = *historyDirectory
		}
		client, e := tlsutil.HTTPClient(*httpCA, *httpCert, *httpKey, *httpServerName, 10*time.Second)
		if e != nil {
			return e
		}
		pf.Client = client
		keys, e := configutil.LoadKeyring(*heartbeatKeyring)
		if e != nil {
			return e
		}
		pf.HeartbeatKeys = keys
		checkCtx, cancel := preflightContext(ctx, *runTimeout)
		defer cancel()
		return executePreflight(checkCtx, pf, true)
	case "versions", "rollback":
		client, e := tlsutil.HTTPClient(*httpCA, *httpCert, *httpKey, *httpServerName, 10*time.Second)
		if e != nil {
			return e
		}
		return executeHistory(ctx, command, *state, *receiver, historyConfig, secret, security, client)
	case "run":
		if *runTimeout < 0 {
			return errors.New("run-timeout must be non-negative")
		}
		if *runTimeout > 0 {
			var stop context.CancelFunc
			ctx, stop = context.WithTimeout(ctx, *runTimeout)
			defer stop()
		}
		client, err := tlsutil.HTTPClient(*httpCA, *httpCert, *httpKey, *httpServerName, 10*time.Second)
		if err != nil {
			return err
		}
		cfg, err := scheduler.LoadConfig(*schedulerConfig)
		if err != nil {
			return err
		}
		if *selectionStrategy != "" {
			cfg.SelectionStrategy = *selectionStrategy
		}
		if err = cfg.Validate(); err != nil {
			return err
		}
		heartbeatKeys, err := configutil.LoadKeyring(*heartbeatKeyring)
		if err != nil {
			return err
		}
		password, token := *natsPassword, *natsToken
		if password == "" {
			password = os.Getenv("NATS_PASSWORD")
		}
		if token == "" {
			token = os.Getenv("NATS_TOKEN")
		}
		if *requirePreflight {
			pf := preflightOptions()
			pf.Client = client
			pf.HeartbeatKeys = heartbeatKeys
			checkCtx, cancel := preflightContext(ctx, *runTimeout)
			e := executePreflight(checkCtx, pf, false)
			cancel()
			if e != nil {
				return e
			}
		}
		receipt, err := batch.Run(ctx, batch.RunOptions{StateRoot: *state, SenderURL: *sender, ReceiverURL: *receiver, Resume: *resume, Client: client, QoS: qosConfig, SchedulerConfig: cfg, MaxAttempts: *attempts, Timeout: *timeout, Tick: *tick, HeartbeatTTL: *heartbeatTTL, HeartbeatKeys: heartbeatKeys, RequireAuthenticatedHeartbeats: *requireHeartbeats, Security: security, ControlTokenFile: *controlToken, NATS: natsutil.Config{URL: *natsURL, Name: "transfer-batch", User: *natsUser, Password: password, Token: token, Creds: *natsCreds, CA: *natsCA, Cert: *natsCert, Key: *natsKey}}, secret)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	case "status":
		progress, err := batch.Status(*state, secret, security)
		if err != nil {
			return err
		}
		return printJSON(progress)
	case "verify":
		if *dest == "" {
			return errors.New("--dest-root is required")
		}
		receipt, err := batch.Verify(*state, *dest, secret, security)
		if err != nil {
			return err
		}
		return printJSON(receipt)
	}
	return nil
}
func printJSON(v any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(v)
}
