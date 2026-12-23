package main

import (
	"fmt"
	"strings"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
	"github.com/capstone/secure-transfer/internal/manifest"
)

type recipientRef struct {
	ReceiverID    string
	ReceiverKeyID string
}

// parseRecipients pairs comma-separated Receiver IDs and key IDs. These are
// public identifiers; key material is still read only from keyring files.
func parseRecipients(ids, keyIDs string) ([]recipientRef, error) {
	idList, keyList := strings.Split(ids, ","), strings.Split(keyIDs, ",")
	if len(idList) != len(keyList) {
		return nil, fmt.Errorf("-receiver-id lists %d receivers but -receiver-key-id lists %d keys", len(idList), len(keyList))
	}
	if len(idList) > manifest.MaxRecipients {
		return nil, fmt.Errorf("at most %d receivers are supported", manifest.MaxRecipients)
	}
	refs := make([]recipientRef, 0, len(idList))
	seen := make(map[string]bool, len(idList))
	for i := range idList {
		ref := recipientRef{ReceiverID: strings.TrimSpace(idList[i]), ReceiverKeyID: strings.TrimSpace(keyList[i])}
		if len(idList) > 1 && (ref.ReceiverID == "" || ref.ReceiverKeyID == "") {
			return nil, fmt.Errorf("receiver %d has an empty ID or key ID", i+1)
		}
		if seen[ref.ReceiverID] {
			return nil, fmt.Errorf("duplicate receiver %q", ref.ReceiverID)
		}
		seen[ref.ReceiverID] = true
		refs = append(refs, ref)
	}
	return refs, nil
}

func resolveRecipientKeys(ring *keyenvelope.PublicKeyring, refs []recipientRef, now time.Time) ([]manifest.RecipientKey, error) {
	keys := make([]manifest.RecipientKey, 0, len(refs))
	for _, ref := range refs {
		public, err := ring.PublicKey(ref.ReceiverID, ref.ReceiverKeyID, now)
		if err != nil {
			return nil, fmt.Errorf("receiver %s: %w", ref.ReceiverID, err)
		}
		keys = append(keys, manifest.RecipientKey{ReceiverID: ref.ReceiverID, ReceiverKeyID: ref.ReceiverKeyID, PublicKey: public})
	}
	return keys, nil
}

// validateResumedMultiManifest is the multi-receiver counterpart of
// validateResumedManifest: the saved recipient list must match exactly.
func validateResumedMultiManifest(m *manifest.Manifest, secret []byte, refs []recipientRef, senderKeyID string, now time.Time) error {
	if m == nil || len(m.KeyEnvelopes) == 0 || !m.Encryption.Enabled {
		return fmt.Errorf("Sender resume requires an encrypted multi-receiver envelope manifest")
	}
	if !transfercrypto.VerifyManifestSignature(secret, manifest.AuthFields(m), m.ManifestSignature) {
		return fmt.Errorf("Sender resume manifest authentication failed")
	}
	if len(m.Recipients) != len(refs) || len(m.KeyEnvelopes) != len(refs) {
		return fmt.Errorf("Sender resume recipient list mismatch")
	}
	binding := manifest.EnvelopeBindingDigest(m)
	for i, ref := range refs {
		e := m.KeyEnvelopes[i]
		if m.Recipients[i] != ref.ReceiverID || e.ReceiverID != ref.ReceiverID || e.ReceiverKeyID != ref.ReceiverKeyID || e.SenderKeyID != senderKeyID || e.SessionID != m.SessionID || e.ManifestID != m.ManifestID || e.FileID != m.FileID || e.FileVersion != m.FileVersion || e.ManifestBindingDigest != binding {
			return fmt.Errorf("Sender resume envelope identity mismatch for receiver %s", ref.ReceiverID)
		}
		if now.Before(e.CreatedAt.Add(-time.Minute)) || !now.Before(e.ExpiresAt) {
			return fmt.Errorf("Sender resume envelope for receiver %s has expired or is not yet valid", ref.ReceiverID)
		}
	}
	return nil
}
