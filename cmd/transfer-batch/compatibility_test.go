package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
)

type cliCompatibilityFixture struct {
	state, source, destination, secretFile           string
	coordinatorFile, agentFile, receiverEvidenceFile string
}

func newCLICompatibilityFixture(t *testing.T, version int) cliCompatibilityFixture {
	t.Helper()
	root := t.TempDir()
	f := cliCompatibilityFixture{state: filepath.Join(root, "state"), source: filepath.Join(root, "source"), destination: filepath.Join(root, "destination"), secretFile: filepath.Join(root, "hmac-secret")}
	if err := os.Mkdir(f.source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.source, "a"), []byte("compatibility content"), 0600); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	// LoadSecret trims file whitespace; encode random material so no accidental
	// trailing whitespace changes the authenticated fixture used by the CLI.
	secret = []byte(base64.RawStdEncoding.EncodeToString(secret))
	if err := os.WriteFile(f.secretFile, secret, 0600); err != nil {
		t.Fatal(err)
	}
	options := batch.PrepareOptions{SourceRoot: f.source, StateRoot: f.state, ChunkSize: 4, Retention: time.Hour, ManifestVersion: version}
	if version == 2 {
		if _, err := batch.Prepare(context.Background(), options, secret); err != nil {
			t.Fatal(err)
		}
		return f
	}
	makeIdentity := func(id, keyID string) (*identity.Keyring, ed25519.PrivateKey, string) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		file := identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: id, KeyID: keyID, PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(2 * time.Hour), Status: identity.KeyActive}}}
		ring, err := identity.New(file)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Join(root, id+".public.json")
		encoded, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, encoded, 0600); err != nil {
			t.Fatal(err)
		}
		return ring, priv, name
	}
	coordinator, signer, coordFile := makeIdentity("compat-coordinator", "compat-coordinator-key")
	receiverEvidence, receiverSigner, recvFile := makeIdentity("compat-receiver", "compat-evidence-key")
	_, agentSigner, agentFile := makeIdentity("compat-agent", "compat-agent-key")
	defer clear(signer)
	defer clear(receiverSigner)
	defer clear(agentSigner)
	f.coordinatorFile = coordFile
	f.receiverEvidenceFile = recvFile
	f.agentFile = agentFile
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := keyenvelope.NewPublic(keyenvelope.PublicFile{Version: 1, Keys: []keyenvelope.PublicKeyRecord{{ReceiverID: "compat-receiver", KeyID: "compat-envelope-key", PublicKey: base64.RawStdEncoding.EncodeToString(x.PublicKey().Bytes()), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(2 * time.Hour), Status: keyenvelope.KeyActive}}})
	if err != nil {
		t.Fatal(err)
	}
	wrap := make([]byte, 32)
	if _, err := rand.Read(wrap); err != nil {
		t.Fatal(err)
	}
	defer clear(wrap)
	options.EncryptChunks = true
	options.VerificationMode = manifest.VerificationFullList
	options.StorageProfile = manifest.StorageProfileReplicated
	if version == 4 {
		options.StorageProfile = manifest.StorageProfileErasureCoded
		options.ErasureProfile = erasure.Profile{DataShards: 2, ParityShards: 1}
	}
	options.Security = batch.SecurityOptions{CoordinatorKeys: coordinator, CoordinatorSigningKey: signer, ReceiverEvidenceKeys: receiverEvidence, ReceiverPublicKeys: public, SenderWrapKey: wrap}
	options.SecurityPolicy = &batch.SecurityPolicy{CoordinatorID: "compat-coordinator", CoordinatorKeyID: "compat-coordinator-key", ReceiverID: "compat-receiver", ReceiverEvidenceKeyID: "compat-evidence-key", ReceiverEnvelopeKeyID: "compat-envelope-key", RequireAgentSignatures: true, RequireProvenanceV2: true, RequireCapabilities: true}
	if _, err := batch.Prepare(context.Background(), options, secret); err != nil {
		t.Fatal(err)
	}
	return f
}

func compatibilityRun(t *testing.T, args []string) (err error) {
	t.Helper()
	defer func() {
		if value := recover(); value != nil {
			t.Fatalf("CLI configuration caused panic: %v", value)
		}
	}()
	return run(args)
}

func TestCLICompatibilityRejectsExplicitManifestProfileContradictions(t *testing.T) {
	for _, version := range []int{3, 4} {
		t.Run("v"+strconv.Itoa(version), func(t *testing.T) {
			f := newCLICompatibilityFixture(t, version)
			base := []string{"status", "--state", f.state, "--secret-file", f.secretFile, "--coordinator-public-keyring", f.coordinatorFile}
			profile := manifest.StorageProfileErasureCoded
			if version == 4 {
				profile = manifest.StorageProfileReplicated
			}
			for _, change := range []struct{ name, value string }{{"manifest-version", "2"}, {"storage-profile", profile}, {"verification-mode", manifest.VerificationMerkleRoot}} {
				t.Run(change.name, func(t *testing.T) {
					args := append(append([]string(nil), base...), "--"+change.name+"="+change.value)
					err := compatibilityRun(t, args)
					if err == nil || !strings.Contains(err.Error(), "requested manifest profile differs from immutable signed batch") {
						t.Fatalf("explicit %s contradiction did not report signed-policy conflict: %v", change.name, err)
					}
				})
			}
		})
	}
}

func TestCLICompatibilityLegacyCannotClaimAdvancedRequirements(t *testing.T) {
	f := newCLICompatibilityFixture(t, 2)
	base := []string{"status", "--state", f.state, "--secret-file", f.secretFile}
	for _, change := range []struct{ name, value, want string }{
		{"manifest-version", "3", "legacy batch cannot satisfy requested manifest profile"},
		{"manifest-version", "4", "legacy batch cannot satisfy requested manifest profile"},
		{"storage-profile", manifest.StorageProfileErasureCoded, "legacy batch cannot satisfy requested manifest profile"},
		{"verification-mode", manifest.VerificationMerkleRoot, "legacy batch cannot satisfy requested manifest profile"},
		{"encrypt-chunks", "true", "legacy batch cannot satisfy advanced security requirements"},
		{"require-key-envelope", "true", "legacy batch cannot satisfy advanced security requirements"},
		{"require-evidence-provenance-v2", "true", "legacy batch cannot satisfy advanced security requirements"},
		{"require-agent-signatures", "true", "legacy batch cannot satisfy advanced security requirements"},
		{"require-capabilities", "true", "legacy batch cannot satisfy advanced security requirements"},
		{"allow-incremental-reuse", "true", "legacy batch cannot satisfy advanced security requirements"},
	} {
		t.Run(change.name+"="+change.value, func(t *testing.T) {
			args := append(append([]string(nil), base...), "--"+change.name+"="+change.value)
			err := compatibilityRun(t, args)
			if err == nil || !strings.Contains(err.Error(), change.want) {
				t.Fatalf("legacy advanced requirement silently ignored: %v", err)
			}
		})
	}
}

func TestCLICompatibilityMissingTrustedKeysReturnsConfigurationError(t *testing.T) {
	f := newCLICompatibilityFixture(t, 3)
	base := []string{"serve-receiver", "--state", f.state, "--secret-file", f.secretFile, "--dest-root", f.destination}
	tests := []struct {
		name string
		keys []string
		want string
	}{
		{"coordinator", nil, "signed batch requires an independent trusted Coordinator public keyring"},
		{"agent", []string{"--coordinator-public-keyring", f.coordinatorFile, "--receiver-evidence-public-keyring", f.receiverEvidenceFile}, "secure runtime requires trusted Agent and Receiver evidence keyrings"},
		{"receiver", []string{"--coordinator-public-keyring", f.coordinatorFile, "--agent-public-keyring", f.agentFile}, "secure runtime requires trusted Agent and Receiver evidence keyrings"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			args := append(append([]string(nil), base...), test.keys...)
			err := compatibilityRun(t, args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("missing trusted %s configuration did not return explicit error: %v", test.name, err)
			}
		})
	}
	if _, err := os.Stat(f.destination); !os.IsNotExist(err) {
		t.Fatalf("missing trusted keys changed destination: %v", err)
	}
}
