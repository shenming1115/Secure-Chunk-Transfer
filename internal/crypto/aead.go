package transfercrypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	EncryptionAlgorithmXChaCha20Poly1305 = "XChaCha20-Poly1305"
	EncryptionAADVersion                 = 1
	DataKeySize                          = chacha20poly1305.KeySize
	XNonceSize                           = chacha20poly1305.NonceSizeX
)

type ChunkAADFields struct {
	ManifestID        string
	SessionID         string
	FileID            string
	FileVersion       string
	ChunkIndex        int
	Offset            int64
	PlaintextSize     int64
	StorageProfile    string
	GroupID           int
	ShardIndex        int
	ShardRole         string
	DataShards        int
	ParityShards      int
	OriginalGroupSize int64
	OriginalShardSize int64
	GroupHash         string
}

func GenerateDataKey() ([]byte, error) {
	key := make([]byte, DataKeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

func GenerateXNonce() ([]byte, error) {
	nonce := make([]byte, XNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

func EncodeKey(key []byte) string { return base64.RawStdEncoding.EncodeToString(key) }

func DecodeKey(value string) ([]byte, error) {
	key, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil || len(key) != DataKeySize {
		return nil, fmt.Errorf("data key must be %d bytes encoded as unpadded base64", DataKeySize)
	}
	return key, nil
}

func LoadDataKey(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("data key file is required for encrypted manifests")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodeKey(string(b))
}

func ChunkAAD(fields ChunkAADFields) []byte {
	domain := "secure-transfer-chunk-aad-v1"
	if fields.StorageProfile == "erasure-coded" {
		domain = "secure-transfer-chunk-aad-v2"
	}
	return []byte(strings.Join([]string{
		domain, fields.ManifestID, fields.SessionID,
		fields.FileID, fields.FileVersion, strconv.Itoa(fields.ChunkIndex),
		strconv.FormatInt(fields.Offset, 10), strconv.FormatInt(fields.PlaintextSize, 10),
		fields.StorageProfile, strconv.Itoa(fields.GroupID), strconv.Itoa(fields.ShardIndex), fields.ShardRole,
		strconv.Itoa(fields.DataShards), strconv.Itoa(fields.ParityShards), strconv.FormatInt(fields.OriginalGroupSize, 10), strconv.FormatInt(fields.OriginalShardSize, 10), fields.GroupHash,
	}, "\n"))
}

func EncryptChunk(key, nonce, plaintext []byte, fields ChunkAADFields) ([]byte, error) {
	if len(nonce) != XNonceSize {
		return nil, fmt.Errorf("XChaCha20 nonce must be %d bytes", XNonceSize)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, ChunkAAD(fields)), nil
}

func DecryptChunk(key, nonce, ciphertext []byte, fields ChunkAADFields) ([]byte, error) {
	if len(nonce) != XNonceSize {
		return nil, fmt.Errorf("XChaCha20 nonce must be %d bytes", XNonceSize)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, ChunkAAD(fields))
}
