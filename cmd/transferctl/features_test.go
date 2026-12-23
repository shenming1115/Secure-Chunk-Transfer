package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
)

func TestConsoleFeatureConfigurationBuildsCurrentCapabilityRuntime(t *testing.T) {
	makeRing := func(id, keyID string) (*identity.Keyring, ed25519.PrivateKey) {
		t.Helper()
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		r, e := identity.New(identity.File{Version: 1, Keys: []identity.PublicKeyRecord{{AgentID: id, KeyID: keyID, PublicKey: base64.RawStdEncoding.EncodeToString(pub), ActivatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Status: identity.KeyActive}}})
		if e != nil {
			t.Fatal(e)
		}
		return r, priv
	}
	sec := batch.SecurityOptions{SenderWrapKey: bytes.Repeat([]byte{13}, 32)}
	sec.CoordinatorKeys, sec.CoordinatorSigningKey = makeRing("coordinator", "coordinator-key")
	sec.AgentKeys, _ = makeRing("agent", "agent-key")
	sec.ReceiverEvidenceKeys, _ = makeRing("receiver", "receiver-evidence-key")
	x, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	sec.ReceiverPublicKeys, e = keyenvelope.NewPublic(keyenvelope.PublicFile{Version: 1, Keys: []keyenvelope.PublicKeyRecord{{ReceiverID: "receiver", KeyID: "receiver-envelope-key", PublicKey: base64.RawStdEncoding.EncodeToString(x.PublicKey().Bytes()), ActivatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Status: keyenvelope.KeyActive}}})
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	source := filepath.Join(root, "source")
	state := filepath.Join(root, "state")
	if e = os.Mkdir(source, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(source, "sample.bin"), bytes.Repeat([]byte{23}, 2048), 0600); e != nil {
		t.Fatal(e)
	}
	p, e := batch.Prepare(context.Background(), batch.PrepareOptions{SourceRoot: source, StateRoot: state, ChunkSize: 1024, ManifestVersion: 3, EncryptChunks: true, Security: sec, SecurityPolicy: &batch.SecurityPolicy{CoordinatorID: "coordinator", CoordinatorKeyID: "coordinator-key", ReceiverID: "receiver", ReceiverEvidenceKeyID: "receiver-evidence-key", ReceiverEnvelopeKeyID: "receiver-envelope-key", RequireAgentSignatures: true, RequireProvenanceV2: true, RequireCapabilities: true}}, []byte("private-capability-config-test-secret"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = batch.NewSecurityRuntime(p, sec); e == nil {
		t.Fatal("fixture must reproduce missing verifier failure")
	}
	configured := completeConsoleSecurity(p, sec)
	rt, e := batch.NewSecurityRuntime(p, configured)
	if e != nil {
		t.Fatal(e)
	}
	if e = rt.ValidateIssuer(); e != nil {
		t.Fatal(e)
	}
	missing := sec
	missing.AgentKeys = nil
	if _, e = batch.NewSecurityRuntime(p, completeConsoleSecurity(p, missing)); e == nil {
		t.Fatal("missing Agent trust silently bypassed")
	}
	wrong := sec
	_, wrong.CoordinatorSigningKey, e = ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	wrongRT, e := batch.NewSecurityRuntime(p, completeConsoleSecurity(p, wrong))
	if e != nil {
		t.Fatal(e)
	}
	if e = wrongRT.ValidateIssuer(); e == nil {
		t.Fatal("foreign Coordinator signer accepted")
	}
	publicOnly := sec
	publicOnly.CoordinatorSigningKey = nil
	publicRT, e := batch.NewSecurityRuntime(p, completeConsoleSecurity(p, publicOnly))
	if e != nil {
		t.Fatal(e)
	}
	if e = publicRT.ValidateIssuer(); e == nil {
		t.Fatal("missing private issuer accepted")
	}
}
