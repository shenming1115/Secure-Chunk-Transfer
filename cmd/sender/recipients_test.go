package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
)

func TestParseRecipientsPairsIDsAndKeys(t *testing.T) {
	refs, err := parseRecipients("r1, r2,r3", "k1,k2 ,k3")
	if err != nil || len(refs) != 3 || refs[1] != (recipientRef{"r2", "k2"}) {
		t.Fatalf("unexpected recipients %+v err=%v", refs, err)
	}
	single, err := parseRecipients("receiver-a", "key-a")
	if err != nil || len(single) != 1 || single[0] != (recipientRef{"receiver-a", "key-a"}) {
		t.Fatalf("single receiver parsing changed: %+v err=%v", single, err)
	}
	for name, input := range map[string][2]string{
		"count mismatch": {"r1,r2", "k1"},
		"duplicate":      {"r1,r1", "k1,k2"},
		"empty id":       {"r1,", "k1,k2"},
		"empty key":      {"r1,r2", "k1,"},
	} {
		if _, err := parseRecipients(input[0], input[1]); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestResolveRecipientKeysAndMultiResumeValidation(t *testing.T) {
	now := time.Now().UTC()
	var records []keyenvelope.PublicKeyRecord
	for _, id := range []string{"r1", "r2"} {
		private, _ := ecdh.X25519().GenerateKey(rand.Reader)
		records = append(records, keyenvelope.PublicKeyRecord{KeyID: id + "-k", ReceiverID: id, PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Status: keyenvelope.KeyActive})
	}
	ring, err := keyenvelope.NewPublic(keyenvelope.PublicFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: records})
	if err != nil {
		t.Fatal(err)
	}
	refs := []recipientRef{{"r1", "r1-k"}, {"r2", "r2-k"}}
	keys, err := resolveRecipientKeys(ring, refs, now)
	if err != nil || len(keys) != 2 {
		t.Fatalf("resolve failed: %v", err)
	}
	if _, err := resolveRecipientKeys(ring, []recipientRef{{"r3", "r3-k"}}, now); err == nil {
		t.Fatal("unknown receiver key resolved")
	}
	source := filepath.Join(t.TempDir(), "source.bin")
	if err := os.WriteFile(source, []byte("multi receiver resume"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := []byte("sender-test-secret")
	dataKey, _ := transfercrypto.GenerateDataKey()
	m, err := manifest.GenerateV3(context.Background(), source, 4, "", "1", "hmac-default", secret, manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: dataKey})
	if err != nil {
		t.Fatal(err)
	}
	if err := manifest.AttachKeyEnvelopes(m, secret, dataKey, keys, "sender-key", now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := validateResumedMultiManifest(m, secret, refs, "sender-key", now); err != nil {
		t.Fatal(err)
	}
	if err := validateResumedMultiManifest(m, secret, refs[:1], "sender-key", now); err == nil {
		t.Fatal("changed recipient list accepted on resume")
	}
	if err := validateResumedMultiManifest(m, secret, []recipientRef{{"r2", "r2-k"}, {"r1", "r1-k"}}, "sender-key", now); err == nil {
		t.Fatal("reordered recipients accepted on resume")
	}
	if err := validateResumedMultiManifest(m, []byte("wrong"), refs, "sender-key", now); err == nil {
		t.Fatal("wrong manifest secret accepted on resume")
	}
	if err := validateResumedMultiManifest(m, secret, refs, "sender-key", now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired envelopes accepted on resume")
	}
	if err := validateResumedManifest(m, secret, "r1", "r1-k", "sender-key", now); err == nil {
		t.Fatal("single-receiver resume accepted a multi-receiver manifest")
	}
}
