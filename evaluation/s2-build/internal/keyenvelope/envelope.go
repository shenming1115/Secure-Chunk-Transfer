package keyenvelope

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	EnvelopeVersion = 1
	KDFAlgorithm    = "X25519-HKDF-SHA256"
	WrapAlgorithm   = "XChaCha20-Poly1305"
)

type Binding struct {
	SessionID             string    `json:"session_id"`
	ManifestID            string    `json:"manifest_id"`
	ManifestBindingDigest string    `json:"manifest_binding_digest"`
	FileID                string    `json:"file_id"`
	FileVersion           string    `json:"file_version"`
	SenderKeyID           string    `json:"sender_key_id,omitempty"`
	ReceiverID            string    `json:"receiver_id"`
	ReceiverKeyID         string    `json:"receiver_key_id"`
	CreatedAt             time.Time `json:"created_at"`
	ExpiresAt             time.Time `json:"expires_at"`
}

type Envelope struct {
	Version               int       `json:"version"`
	KDF                   string    `json:"kdf"`
	Wrap                  string    `json:"wrap"`
	SessionID             string    `json:"session_id"`
	ManifestID            string    `json:"manifest_id"`
	ManifestBindingDigest string    `json:"manifest_binding_digest"`
	FileID                string    `json:"file_id"`
	FileVersion           string    `json:"file_version"`
	SenderKeyID           string    `json:"sender_key_id,omitempty"`
	ReceiverID            string    `json:"receiver_id"`
	ReceiverKeyID         string    `json:"receiver_key_id"`
	CreatedAt             time.Time `json:"created_at"`
	ExpiresAt             time.Time `json:"expires_at"`
	EphemeralPublicKey    string    `json:"ephemeral_public_key"`
	Nonce                 string    `json:"nonce"`
	Ciphertext            string    `json:"ciphertext"`
}

type authenticatedMetadata struct {
	Version               int       `json:"version"`
	KDF                   string    `json:"kdf"`
	Wrap                  string    `json:"wrap"`
	SessionID             string    `json:"session_id"`
	ManifestID            string    `json:"manifest_id"`
	ManifestBindingDigest string    `json:"manifest_binding_digest"`
	FileID                string    `json:"file_id"`
	FileVersion           string    `json:"file_version"`
	SenderKeyID           string    `json:"sender_key_id,omitempty"`
	ReceiverID            string    `json:"receiver_id"`
	ReceiverKeyID         string    `json:"receiver_key_id"`
	CreatedAt             time.Time `json:"created_at"`
	ExpiresAt             time.Time `json:"expires_at"`
	EphemeralPublicKey    string    `json:"ephemeral_public_key"`
}

func WrapKey(dataKey, receiverPublicKey []byte, binding Binding) (Envelope, error) {
	if len(dataKey) != 32 {
		return Envelope{}, errors.New("session data key must be 32 bytes")
	}
	if err := validateBinding(binding); err != nil {
		return Envelope{}, err
	}
	curve := ecdh.X25519()
	receiver, err := curve.NewPublicKey(receiverPublicKey)
	if err != nil {
		return Envelope{}, fmt.Errorf("receiver X25519 public key: %w", err)
	}
	ephemeral, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return Envelope{}, err
	}
	shared, err := ephemeral.ECDH(receiver)
	if err != nil {
		return Envelope{}, err
	}
	envelope := Envelope{Version: EnvelopeVersion, KDF: KDFAlgorithm, Wrap: WrapAlgorithm, SessionID: binding.SessionID, ManifestID: binding.ManifestID, ManifestBindingDigest: binding.ManifestBindingDigest, FileID: binding.FileID, FileVersion: binding.FileVersion, SenderKeyID: binding.SenderKeyID, ReceiverID: binding.ReceiverID, ReceiverKeyID: binding.ReceiverKeyID, CreatedAt: binding.CreatedAt.UTC(), ExpiresAt: binding.ExpiresAt.UTC(), EphemeralPublicKey: base64.RawStdEncoding.EncodeToString(ephemeral.PublicKey().Bytes())}
	aad := envelopeAAD(envelope)
	kek, err := deriveKEK(shared, aad)
	if err != nil {
		return Envelope{}, err
	}
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	envelope.Nonce = base64.RawURLEncoding.EncodeToString(nonce)
	envelope.Ciphertext = base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nonce, dataKey, aad))
	return envelope, nil
}

func UnwrapKey(envelope Envelope, receiverPrivateKey []byte, expected Binding, now time.Time) ([]byte, error) {
	if err := validateEnvelope(envelope); err != nil {
		return nil, err
	}
	if now.Before(envelope.CreatedAt.Add(-time.Minute)) || !now.Before(envelope.ExpiresAt) {
		return nil, errors.New("session-key envelope is not currently valid")
	}
	if envelope.SessionID != expected.SessionID || envelope.ManifestID != expected.ManifestID || envelope.ManifestBindingDigest != expected.ManifestBindingDigest || envelope.FileID != expected.FileID || envelope.FileVersion != expected.FileVersion || envelope.SenderKeyID != expected.SenderKeyID || envelope.ReceiverID != expected.ReceiverID || envelope.ReceiverKeyID != expected.ReceiverKeyID || !envelope.CreatedAt.Equal(expected.CreatedAt) || !envelope.ExpiresAt.Equal(expected.ExpiresAt) {
		return nil, errors.New("session-key envelope binding mismatch")
	}
	curve := ecdh.X25519()
	private, err := curve.NewPrivateKey(receiverPrivateKey)
	if err != nil {
		return nil, fmt.Errorf("receiver X25519 private key: %w", err)
	}
	ephemeralBytes, err := base64.RawStdEncoding.DecodeString(envelope.EphemeralPublicKey)
	if err != nil {
		return nil, errors.New("invalid envelope ephemeral public key")
	}
	ephemeral, err := curve.NewPublicKey(ephemeralBytes)
	if err != nil {
		return nil, errors.New("invalid envelope ephemeral public key")
	}
	shared, err := private.ECDH(ephemeral)
	if err != nil {
		return nil, err
	}
	aad := envelopeAAD(envelope)
	kek, err := deriveKEK(shared, aad)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(envelope.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, errors.New("invalid envelope nonce")
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid envelope ciphertext")
	}
	aead, _ := chacha20poly1305.NewX(kek)
	dataKey, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || len(dataKey) != 32 {
		return nil, errors.New("session-key envelope authentication failed")
	}
	return dataKey, nil
}

func Digest(envelope Envelope) string {
	b, _ := json.Marshal(envelope)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func envelopeAAD(envelope Envelope) []byte {
	metadata := authenticatedMetadata{Version: envelope.Version, KDF: envelope.KDF, Wrap: envelope.Wrap, SessionID: envelope.SessionID, ManifestID: envelope.ManifestID, ManifestBindingDigest: envelope.ManifestBindingDigest, FileID: envelope.FileID, FileVersion: envelope.FileVersion, SenderKeyID: envelope.SenderKeyID, ReceiverID: envelope.ReceiverID, ReceiverKeyID: envelope.ReceiverKeyID, CreatedAt: envelope.CreatedAt.UTC(), ExpiresAt: envelope.ExpiresAt.UTC(), EphemeralPublicKey: envelope.EphemeralPublicKey}
	b, _ := json.Marshal(metadata)
	return append([]byte("secure-transfer/session-key-envelope/v1\n"), b...)
}

func deriveKEK(shared, aad []byte) ([]byte, error) {
	salt := sha256.Sum256(aad)
	reader := hkdf.New(sha256.New, shared, salt[:], []byte("secure-transfer/x25519-key-wrap/v1"))
	key := make([]byte, chacha20poly1305.KeySize)
	_, err := io.ReadFull(reader, key)
	return key, err
}

func validateBinding(binding Binding) error {
	if binding.SessionID == "" || binding.ManifestID == "" || binding.ManifestBindingDigest == "" || binding.FileID == "" || binding.FileVersion == "" || binding.ReceiverID == "" || binding.ReceiverKeyID == "" || binding.CreatedAt.IsZero() || !binding.ExpiresAt.After(binding.CreatedAt) {
		return errors.New("session-key envelope binding is incomplete")
	}
	return nil
}

func validateEnvelope(envelope Envelope) error {
	if envelope.Version != EnvelopeVersion || envelope.KDF != KDFAlgorithm || envelope.Wrap != WrapAlgorithm {
		return errors.New("unsupported session-key envelope version or algorithms")
	}
	return validateBinding(Binding{SessionID: envelope.SessionID, ManifestID: envelope.ManifestID, ManifestBindingDigest: envelope.ManifestBindingDigest, FileID: envelope.FileID, FileVersion: envelope.FileVersion, SenderKeyID: envelope.SenderKeyID, ReceiverID: envelope.ReceiverID, ReceiverKeyID: envelope.ReceiverKeyID, CreatedAt: envelope.CreatedAt, ExpiresAt: envelope.ExpiresAt})
}
