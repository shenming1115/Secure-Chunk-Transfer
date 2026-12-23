package receiver

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
)

type multiReceiverFixture struct {
	m       *manifest.Manifest
	secret  []byte
	dataKey []byte
	rings   map[string]*keyenvelope.PrivateKeyring
}

func newMultiReceiverFixture(t *testing.T, ids ...string) multiReceiverFixture {
	t.Helper()
	now := time.Now().UTC()
	secret := []byte("multi-receiver-manifest-secret")
	dataKey := bytes.Repeat([]byte{0x24}, 32)
	source := t.TempDir() + "/source"
	if err := os.WriteFile(source, []byte("one file, several receivers"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.GenerateV3(context.Background(), source, 8, "", "1", "hmac-key", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: dataKey})
	if err != nil {
		t.Fatal(err)
	}
	rings := make(map[string]*keyenvelope.PrivateKeyring)
	var recipients []manifest.RecipientKey
	for _, id := range append(append([]string(nil), ids...), "outsider") {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		record := keyenvelope.PublicKeyRecord{KeyID: id + "-key", ReceiverID: id, PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: keyenvelope.KeyActive}
		ring, err := keyenvelope.NewPrivate(keyenvelope.PrivateFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: record, PrivateKey: base64.RawStdEncoding.EncodeToString(private.Bytes())}}})
		if err != nil {
			t.Fatal(err)
		}
		rings[id] = ring
		if id != "outsider" {
			recipients = append(recipients, manifest.RecipientKey{ReceiverID: id, ReceiverKeyID: id + "-key", PublicKey: private.PublicKey().Bytes()})
		}
	}
	if err := manifest.AttachKeyEnvelopes(m, secret, dataKey, recipients, "sender-key", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return multiReceiverFixture{m: m, secret: secret, dataKey: dataKey, rings: rings}
}

func TestEachListedReceiverOpensMultiReceiverSessionWithOwnEnvelope(t *testing.T) {
	f := newMultiReceiverFixture(t, "r1", "r2", "r3")
	for _, id := range []string{"r1", "r2", "r3"} {
		dir := t.TempDir()
		store, err := NewStoreWithOptions(dir+"/out", f.secret, StoreOptions{LedgerPath: dir + "/ledger.json", ReceiverPrivateKeyring: f.rings[id], ReceiverID: id, RequireKeyEnvelope: true}, f.m)
		if err != nil {
			t.Fatalf("listed recipient %s rejected: %v", id, err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
		ledger, err := os.ReadFile(dir + "/ledger.json")
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range [][]byte{f.dataKey, []byte(base64.RawStdEncoding.EncodeToString(f.dataKey)), []byte(base64.RawURLEncoding.EncodeToString(f.dataKey))} {
			if bytes.Contains(ledger, marker) {
				t.Fatalf("receiver %s ledger contains the session data key", id)
			}
		}
	}
}

func TestUnlistedReceiverCannotOpenMultiReceiverSession(t *testing.T) {
	f := newMultiReceiverFixture(t, "r1", "r2")
	dir := t.TempDir()
	_, err := NewStoreWithOptions(dir+"/out", f.secret, StoreOptions{LedgerPath: dir + "/ledger.json", ReceiverPrivateKeyring: f.rings["outsider"], ReceiverID: "outsider", RequireKeyEnvelope: true}, f.m)
	if err == nil || !strings.Contains(err.Error(), "not a listed recipient") {
		t.Fatalf("unlisted receiver was not rejected: %v", err)
	}
}

func TestReceiverCannotUseAnotherRecipientsIdentity(t *testing.T) {
	f := newMultiReceiverFixture(t, "r1", "r2")
	dir := t.TempDir()
	// r1's private keyring presented under r2's identity has no matching key.
	if _, err := NewStoreWithOptions(dir+"/out", f.secret, StoreOptions{LedgerPath: dir + "/ledger.json", ReceiverPrivateKeyring: f.rings["r1"], ReceiverID: "r2", RequireKeyEnvelope: true}, f.m); err == nil {
		t.Fatal("receiver opened another recipient's envelope")
	}
}
