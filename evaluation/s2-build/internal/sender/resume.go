package sender

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	senderResumeStateVersion  = 1
	senderResumeStateMaxBytes = 256 << 20
	senderResumeStateDomain   = "secure-transfer-sender-resume-v1"
)

type senderResumeEnvelope struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type senderResumePayload struct {
	Manifest   *manifest.Manifest `json:"manifest"`
	DataKey    string             `json:"data_key"`
	SourceHash string             `json:"source_hash"`
	SourceSize int64              `json:"source_size"`
}

// SaveResumeState persists the original manifest and data key inside an
// authenticated, encrypted envelope. It checks the complete source contents
// against the manifest before publication. The caller remains responsible for
// manifest signature verification and current key expiry/revocation checks.
func SaveResumeState(path, sourcePath string, m *manifest.Manifest, dataKey, wrapKey []byte) error {
	if len(wrapKey) != chacha20poly1305.KeySize {
		return errors.New("sender resume wrap key must be 32 bytes")
	}
	if err := validateResumeDataKey(m, dataKey); err != nil {
		return err
	}
	if err := validateResumeDestination(path, sourcePath); err != nil {
		return err
	}
	sourceHash, sourceSize, err := fingerprintResumeSource(sourcePath)
	if err != nil {
		return err
	}
	if sourceHash != m.FinalFileHash || sourceSize != m.TotalFileSize {
		return errors.New("sender resume source does not match manifest hash and size")
	}
	payload := senderResumePayload{
		Manifest: m, DataKey: base64.RawStdEncoding.EncodeToString(dataKey),
		SourceHash: sourceHash, SourceSize: sourceSize,
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode sender resume payload: %w", err)
	}
	defer clear(plaintext)
	if len(plaintext) > senderResumeStateMaxBytes {
		return errors.New("sender resume state exceeds 256 MiB")
	}
	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate sender resume nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, []byte(senderResumeStateDomain))
	envelope := senderResumeEnvelope{
		Version: senderResumeStateVersion, Nonce: base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(ciphertext),
	}
	// WriteJSON indents and appends a newline; account for the exact on-disk
	// representation rather than just the smaller pre-base64 plaintext.
	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return fmt.Errorf("encode sender resume envelope: %w", err)
	}
	if len(encoded)+1 > senderResumeStateMaxBytes {
		return errors.New("sender resume state exceeds 256 MiB")
	}
	if err := storageutil.WriteJSON(path, ".sender-resume-*", envelope); err != nil {
		return fmt.Errorf("save sender resume state: %w", err)
	}
	return nil
}

// LoadResumeState authenticates and restores the saved manifest and data key
// without generating a new session, manifest, or nonce. It hashes the entire
// current source, even when its size and timestamps appear unchanged. Signature
// verification and current key expiry/revocation checks belong to the caller.
func LoadResumeState(path, sourcePath string, wrapKey []byte) (*manifest.Manifest, []byte, error) {
	if len(wrapKey) != chacha20poly1305.KeySize {
		return nil, nil, errors.New("sender resume wrap key must be 32 bytes")
	}
	if err := validateResumeDestination(path, sourcePath); err != nil {
		return nil, nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open sender resume state: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("inspect sender resume state: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errors.New("sender resume state must be a regular file")
	}
	if info.Size() > senderResumeStateMaxBytes {
		return nil, nil, errors.New("sender resume state exceeds 256 MiB")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, senderResumeStateMaxBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read sender resume state: %w", err)
	}
	if len(encoded) > senderResumeStateMaxBytes {
		return nil, nil, errors.New("sender resume state exceeds 256 MiB")
	}
	var envelope senderResumeEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		return nil, nil, fmt.Errorf("decode sender resume envelope: %w", err)
	}
	if envelope.Version != senderResumeStateVersion {
		return nil, nil, fmt.Errorf("unsupported sender resume state version %d", envelope.Version)
	}
	nonce, err := base64.RawStdEncoding.Strict().DecodeString(envelope.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, nil, errors.New("invalid sender resume nonce")
	}
	ciphertext, err := base64.RawStdEncoding.Strict().DecodeString(envelope.Ciphertext)
	if err != nil || len(ciphertext) < chacha20poly1305.Overhead {
		return nil, nil, errors.New("invalid sender resume ciphertext")
	}
	aead, err := chacha20poly1305.NewX(wrapKey)
	if err != nil {
		return nil, nil, err
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, []byte(senderResumeStateDomain))
	if err != nil {
		return nil, nil, fmt.Errorf("authenticate sender resume state: %w", err)
	}
	defer clear(plaintext)
	var payload senderResumePayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, nil, fmt.Errorf("decode sender resume payload: %w", err)
	}
	dataKey, err := base64.RawStdEncoding.Strict().DecodeString(payload.DataKey)
	if err != nil {
		return nil, nil, errors.New("invalid sender resume data key encoding")
	}
	if err := validateResumeDataKey(payload.Manifest, dataKey); err != nil {
		clear(dataKey)
		return nil, nil, err
	}
	if payload.SourceSize < 0 || payload.SourceSize != payload.Manifest.TotalFileSize || payload.SourceHash != payload.Manifest.FinalFileHash {
		clear(dataKey)
		return nil, nil, errors.New("sender resume payload does not match manifest hash and size")
	}
	sourceHash, sourceSize, err := fingerprintResumeSource(sourcePath)
	if err != nil {
		clear(dataKey)
		return nil, nil, err
	}
	if sourceHash != payload.SourceHash || sourceSize != payload.SourceSize {
		clear(dataKey)
		return nil, nil, errors.New("sender resume source contents changed")
	}
	return payload.Manifest, dataKey, nil
}

func validateResumeDataKey(m *manifest.Manifest, dataKey []byte) error {
	if m == nil {
		return errors.New("sender resume manifest is required")
	}
	if len(dataKey) != 0 && len(dataKey) != chacha20poly1305.KeySize {
		return errors.New("sender resume data key must be 32 bytes")
	}
	if m.Encryption.Enabled && len(dataKey) != chacha20poly1305.KeySize {
		return errors.New("encrypted sender resume manifest requires a 32-byte data key")
	}
	return nil
}

func validateResumeDestination(path, sourcePath string) error {
	if path == "" || sourcePath == "" {
		return errors.New("sender resume state and source paths are required")
	}
	stateAbsolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve sender resume state path: %w", err)
	}
	sourceAbsolute, err := filepath.Abs(sourcePath)
	if err != nil {
		return fmt.Errorf("resolve sender resume source path: %w", err)
	}
	if stateAbsolute == sourceAbsolute || (runtime.GOOS == "windows" && strings.EqualFold(stateAbsolute, sourceAbsolute)) {
		return errors.New("sender resume state cannot replace its source file")
	}
	source, err := os.Stat(sourcePath)
	if err != nil {
		return fmt.Errorf("inspect sender resume source: %w", err)
	}
	if !source.Mode().IsRegular() {
		return errors.New("sender resume source must be a regular file")
	}
	destination, err := os.Lstat(path)
	if err == nil && destination.Mode()&os.ModeSymlink != 0 {
		return errors.New("sender resume state must not be a symbolic link")
	}
	if err == nil && os.SameFile(source, destination) {
		return errors.New("sender resume state cannot replace its source file")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect sender resume destination: %w", err)
	}
	if err == nil && !destination.Mode().IsRegular() {
		return errors.New("sender resume state must be a regular file")
	}
	return nil
}

func fingerprintResumeSource(path string) (string, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open sender resume source: %w", err)
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return "", 0, fmt.Errorf("inspect sender resume source: %w", err)
	}
	if !before.Mode().IsRegular() {
		return "", 0, errors.New("sender resume source must be a regular file")
	}
	hash := blake3.New()
	size, err := io.Copy(hash, file)
	if err != nil {
		return "", 0, fmt.Errorf("hash sender resume source: %w", err)
	}
	after, err := file.Stat()
	if err != nil {
		return "", 0, fmt.Errorf("reinspect sender resume source: %w", err)
	}
	if size != before.Size() || size != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return "", 0, errors.New("sender resume source changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), size, nil
}

// json.Unmarshal checks that the entire input is one JSON value before invoking
// these methods; the decoder additionally rejects fields outside the format.
func (e *senderResumeEnvelope) UnmarshalJSON(data []byte) error {
	type fields senderResumeEnvelope
	var decoded fields
	if err := decodeResumeFields(data, &decoded); err != nil {
		return err
	}
	*e = senderResumeEnvelope(decoded)
	return nil
}

func (p *senderResumePayload) UnmarshalJSON(data []byte) error {
	type fields senderResumePayload
	var decoded fields
	if err := decodeResumeFields(data, &decoded); err != nil {
		return err
	}
	*p = senderResumePayload(decoded)
	return nil
}

func decodeResumeFields(data []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode(value)
}
