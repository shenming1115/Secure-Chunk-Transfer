package transfercrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

type ManifestAuthFields struct {
	FormatVersion       int
	KeyID               string
	FileID              string
	FileVersion         string
	SessionID           string
	TotalFileSize       int64
	ChunkSize           int64
	TotalChunks         int
	FinalFileHash       string
	MerkleRoot          string
	ManifestID          string
	VerificationMode    string
	EncryptionEnabled   bool
	EncryptionVersion   int
	EncryptionAlgorithm string
	NonceEncoding       string
	AADVersion          int
	StorageProfile      string
	CodingVersion       int
	DataShards          int
	ParityShards        int
	GroupDataBytes      int64
	EnvelopeDigest      string
	// RecipientsDigest authenticates the multi-receiver recipient list and its
	// per-Receiver envelopes. Empty for single-receiver manifests.
	RecipientsDigest string
}

func SignManifest(secret []byte, fields ManifestAuthFields) string {
	mac := hmac.New(sha256.New, secret)
	values := []string{strconv.Itoa(fields.FormatVersion), fields.KeyID, fields.FileID, fields.FileVersion, fields.SessionID, strconv.FormatInt(fields.TotalFileSize, 10), strconv.FormatInt(fields.ChunkSize, 10), strconv.Itoa(fields.TotalChunks), fields.FinalFileHash, fields.MerkleRoot}
	if fields.FormatVersion >= 3 {
		values = append([]string{"secure-transfer-manifest-auth-v3"}, values...)
		values = append(values, fields.ManifestID, fields.VerificationMode, strconv.FormatBool(fields.EncryptionEnabled), strconv.Itoa(fields.EncryptionVersion), fields.EncryptionAlgorithm, fields.NonceEncoding, strconv.Itoa(fields.AADVersion))
	}
	if fields.FormatVersion >= 4 {
		values[0] = "secure-transfer-manifest-auth-v4"
		values = append(values, fields.StorageProfile, strconv.Itoa(fields.CodingVersion), strconv.Itoa(fields.DataShards), strconv.Itoa(fields.ParityShards), strconv.FormatInt(fields.GroupDataBytes, 10))
	}
	if fields.EnvelopeDigest != "" {
		values = append(values, "secure-transfer-manifest-envelope-v1", fields.EnvelopeDigest)
	}
	if fields.RecipientsDigest != "" {
		values = append(values, "secure-transfer-manifest-recipients-v1", fields.RecipientsDigest)
	}
	mac.Write([]byte(strings.Join(values, "\n")))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyManifestSignature(secret []byte, fields ManifestAuthFields, signature string) bool {
	want, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(SignManifest(secret, fields))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}
