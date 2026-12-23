package manifest

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
)

type testRecipient struct {
	RecipientKey
	private []byte
}

func newTestRecipients(t *testing.T, ids ...string) []testRecipient {
	t.Helper()
	out := make([]testRecipient, 0, len(ids))
	for _, id := range ids {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, testRecipient{RecipientKey{ReceiverID: id, ReceiverKeyID: id + "-k1", PublicKey: private.PublicKey().Bytes()}, private.Bytes()})
	}
	return out
}

func encryptedTestManifest(t *testing.T) (*Manifest, []byte, []byte, string) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(source, bytes.Repeat([]byte("multi-receiver-"), 40), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := transfercrypto.GenerateDataKey()
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("manifest-secret")
	m, err := GenerateV3(context.Background(), source, 64, "", "1", "key", secret, GenerateOptions{VerificationMode: VerificationMerkleRoot, DataKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return m, key, secret, filepath.Join(dir, "manifest.json")
}

func recipientKeys(recipients []testRecipient) []RecipientKey {
	keys := make([]RecipientKey, len(recipients))
	for i, r := range recipients {
		keys[i] = r.RecipientKey
	}
	return keys
}

func TestMultiReceiverEnvelopesEachUnwrapTheSameDataKey(t *testing.T) {
	m, dataKey, secret, path := encryptedTestManifest(t)
	recipients := newTestRecipients(t, "r1", "r2", "r3")
	now := time.Now().UTC()
	if err := AttachKeyEnvelopes(m, secret, dataKey, recipientKeys(recipients), "sender-1", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, m); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !transfercrypto.VerifyManifestSignature(secret, AuthFields(loaded), loaded.ManifestSignature) {
		t.Fatal("multi-receiver manifest signature did not verify")
	}
	if strings.Join(loaded.Recipients, ",") != "r1,r2,r3" || len(loaded.KeyEnvelopes) != 3 || loaded.KeyEnvelope != nil || !IsMultiReceiver(loaded) || !HasKeyEnvelope(loaded) {
		t.Fatalf("manifest does not list all recipients: %v envelopes=%d", loaded.Recipients, len(loaded.KeyEnvelopes))
	}
	for _, r := range recipients {
		envelope, err := EnvelopeFor(loaded, r.ReceiverID)
		if err != nil {
			t.Fatal(err)
		}
		binding := keyenvelope.Binding{SessionID: loaded.SessionID, ManifestID: loaded.ManifestID, ManifestBindingDigest: EnvelopeBindingDigest(loaded), FileID: loaded.FileID, FileVersion: loaded.FileVersion, SenderKeyID: "sender-1", ReceiverID: r.ReceiverID, ReceiverKeyID: r.ReceiverKeyID, CreatedAt: envelope.CreatedAt, ExpiresAt: envelope.ExpiresAt}
		got, err := keyenvelope.UnwrapKey(*envelope, r.private, binding, time.Now().UTC())
		if err != nil || !bytes.Equal(got, dataKey) {
			t.Fatalf("recipient %s could not unwrap the session key: %v", r.ReceiverID, err)
		}
	}
	// A recipient cannot open another recipient's envelope.
	envelope, _ := EnvelopeFor(loaded, "r2")
	binding := keyenvelope.Binding{SessionID: loaded.SessionID, ManifestID: loaded.ManifestID, ManifestBindingDigest: EnvelopeBindingDigest(loaded), FileID: loaded.FileID, FileVersion: loaded.FileVersion, SenderKeyID: "sender-1", ReceiverID: "r2", ReceiverKeyID: "r2-k1", CreatedAt: envelope.CreatedAt, ExpiresAt: envelope.ExpiresAt}
	if _, err := keyenvelope.UnwrapKey(*envelope, recipients[0].private, binding, time.Now().UTC()); err == nil {
		t.Fatal("r1 private key opened r2's envelope")
	}
	if _, err := EnvelopeFor(loaded, "intruder"); err == nil {
		t.Fatal("unlisted Receiver obtained an envelope")
	}
}

func TestMultiReceiverRecipientListIsAuthenticated(t *testing.T) {
	m, dataKey, secret, _ := encryptedTestManifest(t)
	now := time.Now().UTC()
	if err := AttachKeyEnvelopes(m, secret, dataKey, recipientKeys(newTestRecipients(t, "r1", "r2", "r3")), "", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	dropped := *m
	dropped.Recipients = m.Recipients[:2]
	dropped.KeyEnvelopes = m.KeyEnvelopes[:2]
	if transfercrypto.VerifyManifestSignature(secret, AuthFields(&dropped), m.ManifestSignature) {
		t.Fatal("removing a recipient kept a valid manifest signature")
	}
	swapped := *m
	swapped.KeyEnvelopes = append([]keyenvelope.Envelope(nil), m.KeyEnvelopes...)
	swapped.KeyEnvelopes[1].Ciphertext = swapped.KeyEnvelopes[2].Ciphertext
	if transfercrypto.VerifyManifestSignature(secret, AuthFields(&swapped), m.ManifestSignature) {
		t.Fatal("replacing an envelope kept a valid manifest signature")
	}
}

func TestLoadRejectsInconsistentRecipientLists(t *testing.T) {
	m, dataKey, secret, path := encryptedTestManifest(t)
	now := time.Now().UTC()
	if err := AttachKeyEnvelopes(m, secret, dataKey, recipientKeys(newTestRecipients(t, "r1", "r2")), "", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Manifest){
		"order mismatch":     func(c *Manifest) { c.Recipients = []string{"r2", "r1"} },
		"count mismatch":     func(c *Manifest) { c.Recipients = []string{"r1", "r2", "r3"} },
		"duplicate":          func(c *Manifest) { c.Recipients = []string{"r1", "r1"} },
		"both envelope kind": func(c *Manifest) { e := c.KeyEnvelopes[0]; c.KeyEnvelope = &e },
		"wrong binding": func(c *Manifest) {
			c.KeyEnvelopes = append([]keyenvelope.Envelope(nil), c.KeyEnvelopes...)
			c.KeyEnvelopes[0].SessionID = "other"
		},
	}
	for name, mutate := range cases {
		copyValue := *m
		copyValue.Recipients = append([]string(nil), m.Recipients...)
		mutate(&copyValue)
		if err := Save(path, &copyValue); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("%s: inconsistent recipient list accepted", name)
		}
	}
}

func TestAttachKeyEnvelopesRejectsInvalidRecipientSets(t *testing.T) {
	now := time.Now().UTC()
	for name, ids := range map[string][]string{"single": {"r1"}, "duplicate": {"r1", "r1"}} {
		m, dataKey, secret, _ := encryptedTestManifest(t)
		if err := AttachKeyEnvelopes(m, secret, dataKey, recipientKeys(newTestRecipients(t, ids...)), "", now, now.Add(time.Hour)); err == nil {
			t.Fatalf("%s recipient set accepted", name)
		}
	}
	m, dataKey, secret, _ := encryptedTestManifest(t)
	single := newTestRecipients(t, "r1")[0]
	if err := AttachKeyEnvelope(m, secret, dataKey, single.PublicKey, "r1", "r1-k1", "", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := AttachKeyEnvelopes(m, secret, dataKey, recipientKeys(newTestRecipients(t, "r1", "r2")), "", now, now.Add(time.Hour)); err == nil {
		t.Fatal("multi-receiver envelopes added on top of a single envelope")
	}
}

// Single-receiver manifests must keep the stage0 authentication input and JSON.
func TestSingleReceiverManifestUnchangedByMultiReceiverSupport(t *testing.T) {
	m, dataKey, secret, path := encryptedTestManifest(t)
	now := time.Now().UTC()
	r := newTestRecipients(t, "r1")[0]
	if err := AttachKeyEnvelope(m, secret, dataKey, r.PublicKey, "r1", "r1-k1", "", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	fields := AuthFields(m)
	if fields.RecipientsDigest != "" || RecipientsDigest(m) != "" || IsMultiReceiver(m) {
		t.Fatal("single-receiver manifest gained a recipients digest")
	}
	legacy := fields
	legacy.RecipientsDigest = ""
	if transfercrypto.SignManifest(secret, legacy) != m.ManifestSignature {
		t.Fatal("single-receiver manifest signature changed")
	}
	if err := Save(path, m); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "recipients") || strings.Contains(string(raw), "key_envelopes") {
		t.Fatal("single-receiver manifest JSON contains multi-receiver fields")
	}
	envelope, err := EnvelopeFor(m, "r1")
	if err != nil || envelope != m.KeyEnvelope {
		t.Fatal("single-receiver envelope lookup changed")
	}
}
