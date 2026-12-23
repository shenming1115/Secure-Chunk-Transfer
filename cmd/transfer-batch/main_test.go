package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
)

// Exercise parsed explicit-false flags against an actual signed prepared plan.
// Omitted defaults are allowed; an operator's explicit contradiction is not.
func TestExplicitFalseCannotContradictSignedBatchPolicy(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	state := filepath.Join(root, "state")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "a"), []byte("secure"), 0600); err != nil {
		t.Fatal(err)
	}
	makeKeys := func(id, keyID string) (*identity.Keyring, ed25519.PrivateKey, string) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		data := identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: id, KeyID: keyID, PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(2 * time.Hour), Status: identity.KeyActive}}}
		ring, err := identity.New(data)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(root, id+".public.json")
		encoded, _ := json.Marshal(data)
		if err := os.WriteFile(file, encoded, 0600); err != nil {
			t.Fatal(err)
		}
		return ring, priv, file
	}
	coord, private, coordFile := makeKeys("coordinator", "coordinator-key")
	recv, _, _ := makeKeys("receiver", "receiver-key")
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := keyenvelope.NewPublic(keyenvelope.PublicFile{Version: 1, Keys: []keyenvelope.PublicKeyRecord{{ReceiverID: "receiver", KeyID: "envelope-key", PublicKey: base64.RawStdEncoding.EncodeToString(x.PublicKey().Bytes()), ActivatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(2 * time.Hour), Status: keyenvelope.KeyActive}}})
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("private-cli-test-secret")
	secretFile := filepath.Join(root, "secret")
	if err := os.WriteFile(secretFile, secret, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = batch.Prepare(context.Background(), batch.PrepareOptions{SourceRoot: source, StateRoot: state, ChunkSize: 4, ManifestVersion: 3, EncryptChunks: true, Security: batch.SecurityOptions{CoordinatorKeys: coord, CoordinatorSigningKey: private, ReceiverEvidenceKeys: recv, ReceiverPublicKeys: pub, SenderWrapKey: bytes.Repeat([]byte{1}, 32)}, SecurityPolicy: &batch.SecurityPolicy{CoordinatorID: "coordinator", CoordinatorKeyID: "coordinator-key", ReceiverID: "receiver", ReceiverEvidenceKeyID: "receiver-key", ReceiverEnvelopeKeyID: "envelope-key", RequireAgentSignatures: true, RequireProvenanceV2: true, RequireCapabilities: true, AllowIncrementalReuse: true}}, secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"encrypt-chunks", "require-key-envelope", "require-agent-signatures", "require-evidence-provenance-v2", "require-capabilities", "allow-incremental-reuse"} {
		t.Run(name, func(t *testing.T) {
			err := run([]string{"status", "--state", state, "--secret-file", secretFile, "--coordinator-public-keyring", coordFile, "--" + name + "=false"})
			if err == nil || !strings.Contains(err.Error(), "--"+name+" differs from immutable signed batch policy") {
				t.Fatalf("explicit contradictory boolean ignored: %v", err)
			}
		})
	}
	if err := run([]string{"status", "--state", state, "--secret-file", secretFile, "--coordinator-public-keyring", coordFile}); err == nil || strings.Contains(err.Error(), "immutable") {
		t.Fatalf("omitted security defaults treated as override: %v", err)
	}
}
