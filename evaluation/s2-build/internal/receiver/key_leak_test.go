package receiver

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestSessionKeyNotSerializedToManifestLedgerCheckpointOrAudit(t *testing.T) {
	now := time.Now().UTC()
	secret := []byte("manifest-and-audit-secret")
	dataKey := bytes.Repeat([]byte{0x42}, 32)
	dir := t.TempDir()
	source := dir + "/source"
	if err := os.WriteFile(source, []byte("envelope protected payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateV3(context.Background(), source, 64, "envelope-session", "1", "hmac-key", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: dataKey})
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.AttachKeyEnvelope(m, secret, dataKey, private.PublicKey().Bytes(), "receiver", "receiver-key", "sender-key", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	publicRecord := keyenvelope.PublicKeyRecord{KeyID: "receiver-key", ReceiverID: "receiver", PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: keyenvelope.KeyActive}
	privateRing, err := keyenvelope.NewPrivate(keyenvelope.PrivateFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: publicRecord, PrivateKey: base64.RawStdEncoding.EncodeToString(private.Bytes())}}})
	if err != nil {
		t.Fatal(err)
	}
	ledger := dir + "/ledger.json"
	store, err := NewStoreWithOptions(dir+"/out", secret, StoreOptions{LedgerPath: ledger, ReceiverPrivateKeyring: privateRing, ReceiverID: "receiver", RequireKeyEnvelope: true}, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	checkpoint := dir + "/checkpoint.json"
	if err := scheduler.SaveCheckpoint(checkpoint, m.FileID, m.SessionID, scheduler.NewState(m.TotalChunks)); err != nil {
		t.Fatal(err)
	}
	audit := dir + "/audit.jsonl"
	recorder, err := transfermetrics.NewRecorderWithKey(audit, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(transfermetrics.Event{Type: "session_created", SessionID: m.SessionID, Metrics: map[string]any{"manifest_digest": manifest.IdentityDigest(m)}}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	manifestJSON, _ := json.Marshal(m)
	artifacts := [][]byte{manifestJSON}
	for _, path := range []string{ledger, checkpoint, audit} {
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		artifacts = append(artifacts, b)
	}
	encodings := [][]byte{dataKey, []byte(base64.RawStdEncoding.EncodeToString(dataKey)), []byte(base64.RawURLEncoding.EncodeToString(dataKey))}
	for artifactIndex, artifact := range artifacts {
		for _, marker := range encodings {
			if bytes.Contains(artifact, marker) {
				t.Fatalf("plaintext session key leaked into artifact %d", artifactIndex)
			}
		}
	}
}
