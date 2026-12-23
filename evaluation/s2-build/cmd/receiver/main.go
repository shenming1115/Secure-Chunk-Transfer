package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/evidence"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/reload"
	"github.com/capstone/secure-transfer/internal/tlsutil"
)

func main() {
	outPath := flag.String("out", "", "path to output file")
	listenAddr := flag.String("listen", ":9001", "HTTP listen address")
	secret := flag.String("secret", "", "shared HMAC secret")
	secretFile := flag.String("secret-file", "", "read the HMAC secret from a file; TRANSFER_SECRET is the fallback")
	maxChunkBytes := flag.Int64("max-chunk-bytes", 128<<20, "maximum streamed chunk size")
	maxTransferBytes := flag.Int64("max-transfer-bytes", receiver.DefaultMaxTransferBytes, "maximum plaintext bytes per transfer")
	maxTemporaryBytes := flag.Int64("max-temporary-bytes", receiver.DefaultMaxTemporaryBytes, "aggregate staging, retained shard and upload temporary byte budget")
	maxConcurrentWrites := flag.Int("max-concurrent-writes", receiver.DefaultMaxConcurrentWrites, "maximum admitted uploads; excess uploads retry after write_failed")
	minFreeDiskBytes := flag.Int64("min-free-disk-bytes", receiver.DefaultMinFreeDiskBytes, "minimum caller-available disk bytes kept beyond planned writes")
	tlsCert := flag.String("tls-cert", "", "HTTPS server certificate")
	tlsKey := flag.String("tls-key", "", "HTTPS server private key")
	clientCA := flag.String("client-ca", "", "CA used to verify agent HTTPS client certificates")
	requireClientCert := flag.Bool("require-client-cert", false, "require and verify a per-agent mTLS certificate")
	ledgerPath := flag.String("ledger", "", "persistent receiver state ledger; defaults to <out>.ledger.json")
	stagingPath := flag.String("staging-file", "", "same-directory private staging file; defaults to <out>.partial")
	keyringPath := flag.String("keyring", "", "JSON mapping manifest key IDs to secret-file paths for key rotation")
	debugListen := flag.String("debug-listen", "", "optional pprof and Prometheus-style metrics listen address")
	manifestPath := flag.String("manifest", "", "path to manifest JSON")
	dataKeyFile := flag.String("data-key-file", "", "development-only plaintext session key compatibility file")
	receiverID := flag.String("receiver-id", "", "stable Receiver identity used by the session-key envelope")
	receiverPrivateKeyringPath := flag.String("receiver-private-keyring", "", "versioned X25519 Receiver private keyring")
	requireKeyEnvelope := flag.Bool("require-key-envelope", false, "reject encrypted manifests without a Receiver-bound key envelope")
	sessionRetention := flag.Duration("session-retention", 24*time.Hour, "validated resume-state retention before expiry")
	agentPublicKeyringPath := flag.String("agent-public-keyring", "", "versioned Ed25519 Agent public-key lifecycle keyring")
	requireAgentSignatures := flag.Bool("require-agent-signatures", false, "reject unsigned legacy Agent delivery claims")
	requireProvenanceV2 := flag.Bool("require-evidence-provenance-v2", false, "require actual-content proof v3 and signed Receiver receipts v4")
	evidenceKeyFile := flag.String("evidence-key-file", "", "Ed25519 Receiver receipt signing key (not X25519 envelope key)")
	evidenceKeyID := flag.String("evidence-key-id", "", "Receiver receipt key ID")
	agentKeyringReloadInterval := flag.Duration("agent-keyring-reload-interval", 2*time.Second, "atomic Agent keyring reload interval; 0 disables")
	receiverKeyringReloadInterval := flag.Duration("receiver-keyring-reload-interval", 2*time.Second, "atomic Receiver private-keyring reload interval; 0 disables")
	eventLogPath := flag.String("event-log", "", "append Receiver key lifecycle events as authenticated JSONL")
	capabilityPublicKeyringPath := flag.String("capability-public-keyring", "", "trusted Coordinator Ed25519 capability issuer keyring")
	requireCapabilities := flag.Bool("require-capabilities", false, "require scoped capabilities for Agent chunk delivery")
	asyncFinalize := flag.Bool("async-finalize", false, "S2: hash and publish the final file outside the store lock and report lifecycle finalizing (default off)")
	flag.Parse()
	observability.Start(*debugListen)

	if *outPath == "" {
		log.Fatal("-out is required")
	}
	secretBytes, err := configutil.LoadSecret(*secret, *secretFile, "TRANSFER_SECRET")
	if err != nil {
		log.Fatal(err)
	}
	if *manifestPath == "" {
		log.Fatal("-manifest is required in Stage 2 so the receiver can reject unknown sessions")
	}

	m, err := loadManifest(*manifestPath)
	if err != nil {
		log.Fatal(err)
	}
	receiverPrivateKeyring, err := keyenvelope.LoadPrivate(*receiverPrivateKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	if m.KeyEnvelope != nil && *dataKeyFile != "" {
		log.Fatal("production key envelope cannot be combined with development -data-key-file")
	}
	if m.KeyEnvelope != nil && (*receiverID == "" || receiverPrivateKeyring == nil) {
		log.Fatal("manifest key envelope requires -receiver-id and -receiver-private-keyring")
	}
	if *requireKeyEnvelope && receiverPrivateKeyring == nil {
		log.Fatal("-require-key-envelope requires -receiver-private-keyring")
	}
	keyring, err := configutil.LoadKeyring(*keyringPath)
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
	capabilityIssuerRing, err := identity.Load(*capabilityPublicKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	if *requireCapabilities && (capabilityIssuerRing == nil || agentPublicKeyring == nil || !*requireAgentSignatures) {
		log.Fatal("-require-capabilities requires -capability-public-keyring, -agent-public-keyring, and -require-agent-signatures")
	}
	var capabilityVerifier *capability.Verifier
	if capabilityIssuerRing != nil {
		capabilityVerifier = capability.NewVerifier(capabilityIssuerRing, agentPublicKeyring, 100000)
	}

	var dataKey []byte
	if m.Encryption.Enabled && m.KeyEnvelope == nil {
		dataKey, err = transfercrypto.LoadDataKey(*dataKeyFile)
		if err != nil {
			log.Fatal(err)
		}
	}
	var evidenceKey ed25519.PrivateKey
	if (*evidenceKeyFile != "" || *evidenceKeyID != "") && !*requireProvenanceV2 {
		log.Fatal("Receiver evidence key flags require -require-evidence-provenance-v2")
	}
	if *evidenceKeyFile != "" {
		evidenceKey, err = transfercrypto.LoadAgentPrivateKey(*evidenceKeyFile)
		if err != nil {
			log.Fatal("invalid Receiver evidence signing key")
		}
	}
	store, err := receiver.NewStoreWithOptions(*outPath, secretBytes, receiver.StoreOptions{ResourceLimits: receiver.ResourceLimits{MaxTransferBytes: *maxTransferBytes, MaxTemporaryBytes: *maxTemporaryBytes, MaxConcurrentWrites: *maxConcurrentWrites, MinFreeDiskBytes: *minFreeDiskBytes}, EvidenceSigningKey: evidenceKey, EvidenceKeyID: *evidenceKeyID, RequireProvenanceV2: *requireProvenanceV2, MaxChunkBytes: *maxChunkBytes, LedgerPath: *ledgerPath, StagingPath: *stagingPath, RequirePeerIdentity: *requireClientCert, Keyring: keyring, DataKey: dataKey, ReceiverPrivateKeyring: receiverPrivateKeyring, ReceiverID: *receiverID, RequireKeyEnvelope: *requireKeyEnvelope, Retention: *sessionRetention, AgentPublicKeyring: agentPublicKeyring, RequireAgentSignatures: *requireAgentSignatures, CapabilityVerifier: capabilityVerifier, RequireCapabilities: *requireCapabilities, AsyncFinalize: *asyncFinalize}, m)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	recorder, err := transfermetrics.NewRecorderWithKey(*eventLogPath, secretBytes)
	if err != nil {
		log.Fatal(err)
	}
	defer recorder.Close()
	receiptProtocol, claimProtocol := 0, 0
	if *requireProvenanceV2 {
		receiptProtocol = 4
		claimProtocol = 3
	}
	log.Printf("Receiver evidence_provenance_v2=%t manifest_version=%d receipt_protocol=%d content_claim_protocol=%d", *requireProvenanceV2, m.FormatVersion, receiptProtocol, claimProtocol)
	publicDigest := ""
	if len(evidenceKey) == ed25519.PrivateKeySize {
		publicDigest = fmt.Sprintf("%x", sha256.Sum256(evidenceKey.Public().(ed25519.PublicKey)))
	}
	_ = recorder.Emit(transfermetrics.Event{Type: "receiver_evidence_policy", Metrics: map[string]any{"provenance_required": *requireProvenanceV2, "manifest_version": m.FormatVersion, "destination_id": *receiverID, "receipt_protocol": receiptProtocol, "content_claim_protocol": claimProtocol, "evidence_key_id": *evidenceKeyID, "public_key_sha256": publicDigest, "build_revision": evidence.BuildRevision}})
	reloadContext, stopReload := context.WithCancel(context.Background())
	defer stopReload()
	if agentPublicKeyring != nil && *agentKeyringReloadInterval > 0 {
		changes := make(chan reload.FileChange, 4)
		go reload.WatchFile(reloadContext, *agentPublicKeyringPath, *agentKeyringReloadInterval, changes)
		go runAgentKeyringReloads(reloadContext, changes, agentPublicKeyring, recorder)
	}
	if receiverPrivateKeyring != nil && *receiverKeyringReloadInterval > 0 {
		changes := make(chan reload.FileChange, 4)
		go reload.WatchFile(reloadContext, *receiverPrivateKeyringPath, *receiverKeyringReloadInterval, changes)
		go runReceiverKeyringReloads(reloadContext, changes, receiverPrivateKeyring, recorder)
	}

	log.Printf("receiver listening on %s", *listenAddr)
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("both -tls-cert and -tls-key are required")
	}
	if *requireClientCert && *tlsCert == "" {
		log.Fatal("-require-client-cert requires HTTPS -tls-cert/-tls-key")
	}
	if *tlsCert != "" {
		tlsConfig, configErr := tlsutil.ServerTLSConfig(*clientCA, *requireClientCert)
		if configErr != nil {
			log.Fatal(configErr)
		}
		server := receiverHTTPServer(*listenAddr, store.Handler(), tlsConfig)
		err = server.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = receiverHTTPServer(*listenAddr, store.Handler(), nil).ListenAndServe()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func runAgentKeyringReloads(ctx context.Context, changes <-chan reload.FileChange, ring *identity.Keyring, recorder *transfermetrics.Recorder) {
	for {
		select {
		case <-ctx.Done():
			return
		case change := <-changes:
			now := time.Now().UTC()
			candidate, err := identity.Load(change.Path)
			if err == nil {
				err = ring.Replace(candidate)
			}
			status := "accepted"
			reason := "atomic_snapshot_replaced"
			generation, digest := uint64(0), ""
			if candidate != nil {
				generation, digest = candidate.Metadata()
			}
			if err != nil {
				status = "rejected"
				reason = err.Error()
			}
			_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "trusted_keyring_reload", Status: status, Reason: reason, Metrics: map[string]any{"kind": "agent-ed25519", "generation": generation, "keyring_digest": digest, "candidate_file_digest": change.Digest}})
		}
	}
}

func runReceiverKeyringReloads(ctx context.Context, changes <-chan reload.FileChange, ring *keyenvelope.PrivateKeyring, recorder *transfermetrics.Recorder) {
	for {
		select {
		case <-ctx.Done():
			return
		case change := <-changes:
			now := time.Now().UTC()
			candidate, err := keyenvelope.LoadPrivate(change.Path)
			if err == nil {
				err = ring.Replace(candidate)
			}
			status := "accepted"
			reason := "atomic_snapshot_replaced"
			generation, digest := uint64(0), ""
			if candidate != nil {
				generation, digest = candidate.Metadata()
			}
			if err != nil {
				status = "rejected"
				reason = err.Error()
			}
			_ = recorder.Emit(transfermetrics.Event{Timestamp: now, Type: "trusted_keyring_reload", Status: status, Reason: reason, Metrics: map[string]any{"kind": "receiver-x25519-private", "generation": generation, "keyring_digest": digest, "candidate_file_digest": change.Digest}})
		}
	}
}

func receiverHTTPServer(address string, handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Addr:              address,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
}

func loadManifest(path string) (*manifest.Manifest, error) {
	return manifest.Load(path)
}
