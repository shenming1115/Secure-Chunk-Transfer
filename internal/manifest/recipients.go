package manifest

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/keyenvelope"
)

// MaxRecipients bounds the per-manifest recipient list.
const MaxRecipients = 64

// RecipientKey is one intended Receiver of a multi-receiver session.
type RecipientKey struct {
	ReceiverID    string
	ReceiverKeyID string
	PublicKey     []byte
}

// IsMultiReceiver reports whether the manifest names two or more Receivers.
func IsMultiReceiver(m *Manifest) bool {
	return m != nil && len(m.Recipients) > 1
}

// HasKeyEnvelope reports whether the manifest carries any Receiver-bound
// session-key envelope (single-receiver or multi-receiver form).
func HasKeyEnvelope(m *Manifest) bool {
	return m != nil && (m.KeyEnvelope != nil || len(m.KeyEnvelopes) > 0)
}

// RecipientsDigest is the canonical digest of the recipient list and its
// envelopes. It is empty for single-receiver manifests so their manifest
// authentication input stays identical to stage0.
func RecipientsDigest(m *Manifest) string {
	if m == nil || (len(m.Recipients) == 0 && len(m.KeyEnvelopes) == 0) {
		return ""
	}
	b, _ := json.Marshal(struct {
		Recipients   []string               `json:"recipients"`
		KeyEnvelopes []keyenvelope.Envelope `json:"key_envelopes"`
	}{m.Recipients, m.KeyEnvelopes})
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// EnvelopeFor returns the session-key envelope addressed to receiverID. A
// single-receiver envelope is returned unchanged; a multi-receiver manifest
// must list receiverID as a recipient.
func EnvelopeFor(m *Manifest, receiverID string) (*keyenvelope.Envelope, error) {
	if m == nil {
		return nil, errors.New("manifest is required")
	}
	if m.KeyEnvelope != nil {
		return m.KeyEnvelope, nil
	}
	for i := range m.KeyEnvelopes {
		if m.Recipients[i] == receiverID && m.KeyEnvelopes[i].ReceiverID == receiverID {
			envelope := m.KeyEnvelopes[i]
			return &envelope, nil
		}
	}
	return nil, fmt.Errorf("Receiver %q is not a listed recipient of this manifest", receiverID)
}

// AttachKeyEnvelopes wraps one session data key separately for every
// recipient, lists all recipients in the manifest and re-signs it. Use
// AttachKeyEnvelope for a single Receiver: that keeps the stage0 format.
func AttachKeyEnvelopes(m *Manifest, manifestSecret, dataKey []byte, recipients []RecipientKey, senderKeyID string, createdAt, expiresAt time.Time) error {
	if m == nil || m.FormatVersion < FormatVersion3 || !m.Encryption.Enabled {
		return errors.New("key envelopes require an encrypted v3/v4 manifest")
	}
	if HasKeyEnvelope(m) || len(m.Recipients) > 0 {
		return errors.New("manifest already contains key envelopes or recipients")
	}
	if len(recipients) < 2 {
		return errors.New("multi-receiver envelopes require at least two recipients; use AttachKeyEnvelope for one")
	}
	if len(recipients) > MaxRecipients {
		return fmt.Errorf("at most %d recipients are supported", MaxRecipients)
	}
	seen := make(map[string]bool, len(recipients))
	for _, recipient := range recipients {
		if recipient.ReceiverID == "" || recipient.ReceiverKeyID == "" {
			return errors.New("recipient ID and key ID are required")
		}
		if seen[recipient.ReceiverID] {
			return fmt.Errorf("duplicate recipient %q", recipient.ReceiverID)
		}
		seen[recipient.ReceiverID] = true
	}
	bindingDigest := EnvelopeBindingDigest(m)
	ids := make([]string, 0, len(recipients))
	envelopes := make([]keyenvelope.Envelope, 0, len(recipients))
	for _, recipient := range recipients {
		binding := keyenvelope.Binding{SessionID: m.SessionID, ManifestID: m.ManifestID, ManifestBindingDigest: bindingDigest, FileID: m.FileID, FileVersion: m.FileVersion, SenderKeyID: senderKeyID, ReceiverID: recipient.ReceiverID, ReceiverKeyID: recipient.ReceiverKeyID, CreatedAt: createdAt.UTC(), ExpiresAt: expiresAt.UTC()}
		envelope, err := keyenvelope.WrapKey(dataKey, recipient.PublicKey, binding)
		if err != nil {
			return fmt.Errorf("recipient %s: %w", recipient.ReceiverID, err)
		}
		ids = append(ids, recipient.ReceiverID)
		envelopes = append(envelopes, envelope)
	}
	m.Recipients = ids
	m.KeyEnvelopes = envelopes
	m.ManifestSignature = transfercrypto.SignManifest(manifestSecret, AuthFields(m))
	return nil
}

func validateRecipients(m *Manifest) error {
	if len(m.Recipients) == 0 && len(m.KeyEnvelopes) == 0 {
		return nil
	}
	if len(m.Recipients) > MaxRecipients {
		return fmt.Errorf("manifest lists more than %d recipients", MaxRecipients)
	}
	seen := make(map[string]bool, len(m.Recipients))
	for _, id := range m.Recipients {
		if id == "" || seen[id] {
			return errors.New("manifest recipients must be unique non-empty Receiver IDs")
		}
		seen[id] = true
	}
	if len(m.KeyEnvelopes) == 0 {
		return nil
	}
	if m.KeyEnvelope != nil {
		return errors.New("manifest must not combine key_envelope with key_envelopes")
	}
	if m.FormatVersion < FormatVersion3 || !m.Encryption.Enabled {
		return errors.New("key_envelopes require an encrypted v3/v4 manifest")
	}
	if len(m.KeyEnvelopes) != len(m.Recipients) {
		return errors.New("key_envelopes must list exactly one envelope per recipient")
	}
	bindingDigest := EnvelopeBindingDigest(m)
	for i, envelope := range m.KeyEnvelopes {
		if envelope.Version != keyenvelope.EnvelopeVersion || envelope.KDF != keyenvelope.KDFAlgorithm || envelope.Wrap != keyenvelope.WrapAlgorithm {
			return errors.New("unsupported session-key envelope")
		}
		if envelope.ReceiverID != m.Recipients[i] {
			return errors.New("key_envelopes order does not match recipients")
		}
		if envelope.SessionID != m.SessionID || envelope.ManifestID != m.ManifestID || envelope.FileID != m.FileID || envelope.FileVersion != m.FileVersion || envelope.ManifestBindingDigest != bindingDigest {
			return errors.New("session-key envelope manifest binding mismatch")
		}
	}
	return nil
}
