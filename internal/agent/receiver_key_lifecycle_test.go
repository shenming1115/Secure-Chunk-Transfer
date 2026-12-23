package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

// Live process tests cover actual Receiver restarts. This test isolates the
// pending-receipt / checkpoint / public overlap / retirement trust boundary.
func TestReceiverReceiptKeyCheckpointOverlapRetirement(t *testing.T) {
	for _, path := range []string{"v3-root", "v4-root"} {
		t.Run(path, func(t *testing.T) {
			f := newBoundFixture(t, path)
			oldPending := f.deliver(0, "agent", true)
			keyFile := filepath.Join(t.TempDir(), "receiver.key")
			if err := os.WriteFile(keyFile, []byte(base64.RawStdEncoding.EncodeToString(f.receiverKey)), 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := transfercrypto.LoadAgentPrivateKey(keyFile)
			if err != nil {
				t.Fatal(err)
			}
			if transfercrypto.SignReceiverReceipt(loaded, *oldPending.Receipt) != oldPending.Receipt.ReceiverSignature {
				t.Fatal("durable key changed signature")
			}
			public, nextKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			records := f.state.ReceiverEvidenceKeyring.Records()
			records[0].Status = identity.KeyRotated
			records = append(records, identity.PublicKeyRecord{AgentID: "receiver-cp2", KeyID: "receiver-next", PublicKey: base64.RawStdEncoding.EncodeToString(public), ActivatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), Status: identity.KeyActive})
			overlap, err := identity.New(identity.File{Version: 1, Generation: 2, Keys: records})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.state.ReceiverEvidenceKeyring.Replace(overlap); err != nil {
				t.Fatal(err)
			}
			if err = f.apply(oldPending); err != nil {
				t.Fatalf("in-flight old receipt rejected during overlap: %v", err)
			}
			pending := f.deliver(1, "rescue", true)
			snapshot := filepath.Join(t.TempDir(), "checkpoint.json")
			metadata := scheduler.CheckpointMetadata{AuthKey: f.secret, ManifestDigest: manifest.IdentityDigest(f.m), ExpiresAt: time.Now().Add(time.Hour)}
			if err = scheduler.SaveCheckpointWithMetadata(snapshot, f.m.FileID, f.m.SessionID, f.state, metadata); err != nil {
				t.Fatal(err)
			}
			restored, err := scheduler.LoadCheckpointWithMetadata(snapshot, f.m.FileID, f.m.SessionID, metadata)
			if err != nil {
				t.Fatal(err)
			}
			if restored.ReceiverEvidenceKeyring != nil {
				t.Fatal("checkpoint unexpectedly serialized trust authority")
			}
			restored.ReceiverEvidenceKeyring = overlap
			restored.EvidenceKeyring = f.state.EvidenceKeyring
			if err = restored.ApplyVerifiedResult(pending, f.m, f.secret, time.Now()); err == nil || restored.Agents["rescue"].SecurityTrust != 1 {
				t.Fatal("resumed pending lease must be retried, not penalized")
			}
			// A new key ID must be cryptographically valid independently of old private material.
			rotated := *pending.Receipt
			rotated.ReceiverKeyID = "receiver-next"
			rotated.ReceiverSignature = transfercrypto.SignReceiverReceipt(nextKey, rotated)
			if !transfercrypto.VerifyReceiverReceipt(public, rotated) {
				t.Fatal("new receipt signature invalid")
			}
			retiredAt := time.Now()
			records[0].Status = identity.KeyRevoked
			records[0].RevokedAt = retiredAt
			retired, err := identity.New(identity.File{Version: 1, Generation: 3, Keys: records})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.state.ReceiverEvidenceKeyring.Replace(retired); err != nil {
				t.Fatal(err)
			}
			if err = f.apply(pending); err == nil || f.state.Agents["rescue"].SecurityTrust != 1 || f.state.Agents["rescue"].Quarantined {
				t.Fatal("retired Receiver key blamed Agent")
			}
			if _, err = retired.PublicKey("receiver-cp2", "unrecognized", time.Now()); err == nil {
				t.Fatal("unknown Receiver key accepted")
			}
			historical, err := retired.PublicKey("receiver-cp2", pending.Receipt.ReceiverKeyID, pending.CompletedAt)
			if err != nil || !transfercrypto.VerifyReceiverReceipt(historical, *pending.Receipt) {
				t.Fatal("historical public signature replay failed")
			}
			if _, err = retired.PublicKey("receiver-cp2", pending.Receipt.ReceiverKeyID, retiredAt); err == nil {
				t.Fatal("retired key remains currently authorized")
			}
		})
	}
}

func TestBoundErasureReconstructionRuntimeInvariant(t *testing.T) {
	f := newBoundFixture(t, "v4-root")
	for _, index := range []int{0, 1} {
		r := f.deliver(index, "agent", false)
		if err := f.apply(r); err != nil {
			t.Fatal(err)
		}
		if err := f.state.ValidateInvariants(f.m); err != nil {
			t.Fatal(err)
		}
	}
	reconstructed := f.state.Chunks[2]
	if reconstructed.AssignedAgent != "" || reconstructed.ReconstructedFrom == nil || f.state.Agents["agent"].Completed != 2 {
		t.Fatal("reconstruction invented an Agent delivery")
	}
	source := reconstructed.ReconstructedFrom
	reconstructed.ReconstructedFrom = nil
	if f.state.ValidateInvariants(f.m) == nil {
		t.Fatal("untrusted reason string alone authorized reconstruction")
	}
	wrongGroup := 3
	reconstructed.ReconstructedFrom = &wrongGroup
	if f.state.ValidateInvariants(f.m) == nil {
		t.Fatal("unrelated reconstruction source accepted")
	}
	reconstructed.ReconstructedFrom = source
	if err := f.state.ValidateInvariants(f.m); err != nil {
		t.Fatal(err)
	}
}
