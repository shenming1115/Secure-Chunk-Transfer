package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
)

func TestSenderResumeChecksAuthenticationIdentityAndExpiry(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source.bin")
	if err := os.WriteFile(source, []byte("saved sender session"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := []byte("sender-test-secret")
	key, _ := transfercrypto.GenerateDataKey()
	m, err := manifest.GenerateV3(context.Background(), source, 4, "", "1", "hmac-default", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: key})
	if err != nil {
		t.Fatal(err)
	}
	private, _ := ecdh.X25519().GenerateKey(rand.Reader)
	now := time.Now().UTC()
	if err := manifest.AttachKeyEnvelope(m, secret, key, private.PublicKey().Bytes(), "receiver-a", "receiver-key", "sender-key", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := validateResumedManifest(m, secret, "receiver-a", "receiver-key", "sender-key", now); err != nil {
		t.Fatal(err)
	}
	if err := validateResumeConfiguration(m, 3, manifest.StorageProfileReplicated, "1", "hmac-default", manifest.VerificationMerkleRoot); err != nil {
		t.Fatalf("omitted v3 storage profile must mean replicated: %v", err)
	}
	if m.StorageProfile != "" {
		t.Fatal("resume validation changed signed manifest storage profile")
	}
	if err := validateResumeConfiguration(m, 3, manifest.StorageProfileErasureCoded, "1", "hmac-default", manifest.VerificationMerkleRoot); err == nil {
		t.Fatal("changed storage profile accepted")
	}
	if err := validateResumedManifest(m, secret, "receiver-b", "receiver-key", "sender-key", now); err == nil {
		t.Fatal("receiver identity substitution accepted")
	}
	if err := validateResumedManifest(m, []byte("wrong-secret"), "receiver-a", "receiver-key", "sender-key", now); err == nil {
		t.Fatal("wrong manifest authentication key accepted")
	}
	if err := validateResumedManifest(m, secret, "receiver-a", "receiver-key", "sender-key", now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired envelope accepted")
	}
}

func TestSenderOutputsCannotAliasSourceOrWrappingKey(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(source, []byte("do not overwrite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateSenderOutputPaths(source, source); err == nil {
		t.Fatal("source output collision accepted")
	}
	state := filepath.Join(dir, "state.json")
	if err := os.Link(source, state); err == nil {
		if err := validateSenderOutputPaths(source, state); err == nil {
			t.Fatal("hardlink source output collision accepted")
		}
	}
}
