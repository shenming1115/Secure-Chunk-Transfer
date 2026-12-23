package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/sender"
	"github.com/capstone/secure-transfer/internal/tlsutil"
)

func main() {
	filePath := flag.String("file", "", "path to source file")
	listenAddr := flag.String("listen", ":9000", "HTTP listen address")
	tlsCert := flag.String("tls-cert", "", "HTTPS server certificate")
	tlsKey := flag.String("tls-key", "", "HTTPS server private key")
	clientCA := flag.String("client-ca", "", "CA used to verify agent HTTPS client certificates")
	requireClientCert := flag.Bool("require-client-cert", false, "require and verify agent mTLS certificates")
	debugListen := flag.String("debug-listen", "", "optional pprof and Prometheus-style metrics listen address")
	manifestPath := flag.String("manifest", "", "existing v3/v4 manifest for compatibility delivery")
	dataKeyFile := flag.String("data-key-file", "", "development-only plaintext session key compatibility file")
	manifestOut := flag.String("manifest-out", "transfer-manifest.json", "Receiver-envelope manifest output")
	manifestVersion := flag.Int("manifest-version", 3, "envelope manifest version: 3 replicated or 4 erasure-coded")
	verificationMode := flag.String("verification-mode", manifest.VerificationMerkleRoot, "full-list or merkle-root")
	storageProfile := flag.String("storage-profile", manifest.StorageProfileReplicated, "replicated or erasure-coded")
	chunkSize := flag.Int64("chunk-size", 1<<20, "plaintext shard/chunk size")
	fileVersion := flag.String("file-version", "1", "logical file version")
	manifestKeyID := flag.String("key-id", "hmac-default", "manifest HMAC key ID")
	secret := flag.String("secret", "", "manifest HMAC secret for envelope preparation")
	secretFile := flag.String("secret-file", "", "manifest HMAC secret file; TRANSFER_SECRET fallback")
	receiverPublicKeyringPath := flag.String("receiver-public-keyring", "", "enable production envelope mode with this X25519 Receiver public keyring")
	receiverID := flag.String("receiver-id", "", "intended Receiver identity; a comma-separated list prepares a multi-receiver manifest")
	receiverKeyID := flag.String("receiver-key-id", "", "intended Receiver X25519 key ID; comma-separated in the same order as -receiver-id")
	senderKeyID := flag.String("sender-key-id", "", "optional Sender identity/key identifier bound into the envelope")
	envelopeValidFor := flag.Duration("envelope-valid-for", 24*time.Hour, "session-key envelope validity")
	erasureDataShards := flag.Int("erasure-data-shards", 4, "v4 erasure data shards")
	erasureParityShards := flag.Int("erasure-parity-shards", 2, "v4 erasure parity shards")
	capabilityPublicKeyringPath := flag.String("capability-public-keyring", "", "trusted Coordinator Ed25519 capability issuer keyring")
	capabilityAgentKeyringPath := flag.String("capability-agent-keyring", "", "trusted Agent Ed25519 keyring used for immediate revocation checks")
	requireCapabilities := flag.Bool("require-capabilities", false, "require short-lived scoped capabilities for secure chunk fetches")
	resumeState := flag.String("resume-state", "", "opt-in encrypted local Sender resume state for Receiver-envelope transfers")
	resumeWrapKeyFile := flag.String("resume-wrap-key-file", "", "32-byte unpadded-base64 local key used to encrypt Sender resume state")
	rateBytesPerSecond := flag.Int64("rate-bytes-per-second", 0, "shared Sender payload limit in bytes per second; 0 is unlimited")
	rateBurstBytes := flag.Int64("rate-burst-bytes", 64<<10, "maximum Sender token-bucket burst in bytes")
	flag.Parse()
	observability.Start(*debugListen)

	if *filePath == "" {
		log.Fatal("-file is required")
	}
	if (*resumeState == "") != (*resumeWrapKeyFile == "") {
		log.Fatal("-resume-state and -resume-wrap-key-file must be supplied together")
	}
	if *resumeState != "" && *receiverPublicKeyringPath == "" {
		log.Fatal("Sender resume state requires Receiver-envelope mode")
	}
	if *receiverPublicKeyringPath != "" {
		if err := validateSenderOutputPaths(*filePath, *manifestOut, *resumeState, *resumeWrapKeyFile); err != nil {
			log.Fatal(err)
		}
	}
	issuerRing, err := identity.Load(*capabilityPublicKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	agentRing, err := identity.Load(*capabilityAgentKeyringPath)
	if err != nil {
		log.Fatal(err)
	}
	if *requireCapabilities && (issuerRing == nil || agentRing == nil) {
		log.Fatal("-require-capabilities requires -capability-public-keyring and -capability-agent-keyring")
	}
	if *requireCapabilities && *receiverPublicKeyringPath == "" && *manifestPath == "" {
		log.Fatal("-require-capabilities requires a secure v3/v4 -manifest or Receiver-envelope mode")
	}
	var capabilityVerifier *capability.Verifier
	if issuerRing != nil {
		capabilityVerifier = capability.NewVerifier(issuerRing, agentRing, 100000)
	}
	secureOptions := sender.ServerOptions{CapabilityVerifier: capabilityVerifier, RequireCapabilities: *requireCapabilities, RateBytesPerSecond: *rateBytesPerSecond, RateBurstBytes: *rateBurstBytes}

	var server *sender.Server
	err = nil
	if *receiverPublicKeyringPath != "" {
		if *manifestPath != "" || *dataKeyFile != "" {
			log.Fatal("production Receiver-envelope mode cannot be combined with -manifest or development -data-key-file")
		}
		if *receiverID == "" || *receiverKeyID == "" || *envelopeValidFor <= 0 {
			log.Fatal("envelope mode requires -receiver-id, -receiver-key-id, and positive -envelope-valid-for")
		}
		secretBytes, loadErr := configutil.LoadSecret(*secret, *secretFile, "TRANSFER_SECRET")
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		recipientRefs, loadErr := parseRecipients(*receiverID, *receiverKeyID)
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		multiReceiver := len(recipientRefs) > 1
		publicRing, loadErr := keyenvelope.LoadPublic(*receiverPublicKeyringPath)
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		now := time.Now().UTC()
		var receiverPublicKey []byte
		var recipientKeys []manifest.RecipientKey
		if multiReceiver {
			recipientKeys, loadErr = resolveRecipientKeys(publicRing, recipientRefs, now)
		} else {
			receiverPublicKey, loadErr = publicRing.PublicKey(*receiverID, *receiverKeyID, now)
		}
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		var m *manifest.Manifest
		var dataKey, wrapKey []byte
		resumed := false
		if *resumeState != "" {
			wrapKey, loadErr = transfercrypto.LoadDataKey(*resumeWrapKeyFile)
			if loadErr != nil {
				log.Fatal("invalid Sender resume wrapping key")
			}
			if _, statErr := os.Stat(*resumeState); statErr == nil {
				m, dataKey, loadErr = sender.LoadResumeState(*resumeState, *filePath, wrapKey)
				if loadErr == nil && multiReceiver {
					loadErr = validateResumedMultiManifest(m, secretBytes, recipientRefs, *senderKeyID, now)
				} else if loadErr == nil {
					loadErr = validateResumedManifest(m, secretBytes, *receiverID, *receiverKeyID, *senderKeyID, now)
				}
				if loadErr == nil {
					loadErr = validateResumeConfiguration(m, *manifestVersion, *storageProfile, *fileVersion, *manifestKeyID, *verificationMode)
				}
				if loadErr != nil {
					log.Fatal(loadErr)
				}
				resumed = true
			} else if !os.IsNotExist(statErr) {
				log.Fatal(statErr)
			}
		}
		if !resumed {
			dataKey, loadErr = transfercrypto.GenerateDataKey()
		}
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		if resumed {
			// Keep the original manifest, nonces, session identity and data key.
		} else if *manifestVersion == 3 && *storageProfile == manifest.StorageProfileReplicated {
			m, loadErr = manifest.GenerateV3(context.Background(), *filePath, *chunkSize, "", *fileVersion, *manifestKeyID, secretBytes, manifest.GenerateOptions{VerificationMode: *verificationMode, DataKey: dataKey})
		} else if *manifestVersion == 4 && *storageProfile == manifest.StorageProfileErasureCoded {
			m, loadErr = manifest.GenerateErasureV4(context.Background(), *filePath, *chunkSize, "", *fileVersion, *manifestKeyID, secretBytes, dataKey, *verificationMode, erasure.Profile{DataShards: *erasureDataShards, ParityShards: *erasureParityShards})
		} else {
			log.Fatal("envelope mode requires v3 replicated or v4 erasure-coded profile")
		}
		if loadErr == nil && !resumed && multiReceiver {
			loadErr = manifest.AttachKeyEnvelopes(m, secretBytes, dataKey, recipientKeys, *senderKeyID, now, now.Add(*envelopeValidFor))
		} else if loadErr == nil && !resumed {
			loadErr = manifest.AttachKeyEnvelope(m, secretBytes, dataKey, receiverPublicKey, *receiverID, *receiverKeyID, *senderKeyID, now, now.Add(*envelopeValidFor))
		}
		if loadErr == nil && !resumed && *resumeState != "" {
			loadErr = sender.SaveResumeState(*resumeState, *filePath, m, dataKey, wrapKey)
		}
		if loadErr == nil {
			loadErr = manifest.Save(*manifestOut, m)
		}
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		log.Printf("Receiver-bound envelope manifest prepared at %s session_id=%s receiver_id=%s receiver_key_id=%s resumed=%t", *manifestOut, m.SessionID, *receiverID, *receiverKeyID, resumed)
		server, err = sender.NewSecureServerWithOptions(*filePath, m, dataKey, secureOptions)
	} else if *manifestPath != "" {
		m, loadErr := manifest.Load(*manifestPath)
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		if manifest.HasKeyEnvelope(m) {
			log.Fatal("an envelope manifest must be generated and served in one Sender process; plaintext key recovery is intentionally unavailable")
		}
		var dataKey []byte
		if m.Encryption.Enabled {
			dataKey, loadErr = transfercrypto.LoadDataKey(*dataKeyFile)
			if loadErr != nil {
				log.Fatal(loadErr)
			}
		}
		server, err = sender.NewSecureServerWithOptions(*filePath, m, dataKey, secureOptions)
	} else {
		server, err = sender.NewServerWithOptions(*filePath, secureOptions)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer server.Close()

	log.Printf("sender listening on %s", *listenAddr)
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
		httpServer := &http.Server{Addr: *listenAddr, Handler: server.Handler(), TLSConfig: tlsConfig, ReadHeaderTimeout: 5 * time.Second}
		err = httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = http.ListenAndServe(*listenAddr, server.Handler())
	}
	if err != nil {
		log.Fatal(err)
	}
}

func validateResumedManifest(m *manifest.Manifest, secret []byte, receiverID, receiverKeyID, senderKeyID string, now time.Time) error {
	if m == nil || m.KeyEnvelope == nil || !m.Encryption.Enabled {
		return fmt.Errorf("Sender resume requires an encrypted Receiver-envelope manifest")
	}
	if !transfercrypto.VerifyManifestSignature(secret, manifest.AuthFields(m), m.ManifestSignature) {
		return fmt.Errorf("Sender resume manifest authentication failed")
	}
	e := m.KeyEnvelope
	if e.ReceiverID != receiverID || e.ReceiverKeyID != receiverKeyID || e.SenderKeyID != senderKeyID || e.SessionID != m.SessionID || e.ManifestID != m.ManifestID || e.FileID != m.FileID || e.FileVersion != m.FileVersion || e.ManifestBindingDigest != manifest.EnvelopeBindingDigest(m) {
		return fmt.Errorf("Sender resume envelope identity mismatch")
	}
	if now.Before(e.CreatedAt.Add(-time.Minute)) || !now.Before(e.ExpiresAt) {
		return fmt.Errorf("Sender resume envelope has expired or is not yet valid")
	}
	return nil
}

func validateResumeConfiguration(m *manifest.Manifest, version int, profile, fileVersion, keyID, verificationMode string) error {
	if m == nil {
		return fmt.Errorf("missing Sender resume manifest")
	}
	storedProfile := m.StorageProfile
	if storedProfile == "" {
		storedProfile = manifest.StorageProfileReplicated
	}
	if m.FormatVersion != version || storedProfile != profile || m.FileVersion != fileVersion || m.KeyID != keyID || m.VerificationMode != verificationMode {
		return fmt.Errorf("Sender resume configuration does not match the saved manifest")
	}
	return nil
}

func validateSenderOutputPaths(paths ...string) error {
	for i, path := range paths {
		if path == "" {
			continue
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		info, _ := os.Stat(path)
		for _, other := range paths[:i] {
			if other == "" {
				continue
			}
			previous, err := filepath.Abs(other)
			if err != nil {
				return err
			}
			oldInfo, _ := os.Stat(other)
			if abs == previous || runtime.GOOS == "windows" && strings.EqualFold(abs, previous) || info != nil && oldInfo != nil && os.SameFile(info, oldInfo) {
				return fmt.Errorf("Sender source, manifest output, resume state and wrapping-key paths must be distinct")
			}
		}
	}
	return nil
}
