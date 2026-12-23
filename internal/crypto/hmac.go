package transfercrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

type ChunkAuthFields struct {
	AuthVersion       int
	ManifestID        string
	VerificationMode  string
	FileID            string
	FileVersion       string
	SessionID         string
	Index             int
	Offset            int64
	Size              int64
	Hash              string
	Nonce             string
	PlaintextSize     int64
	PlaintextHash     string
	PayloadHash       string
	AEADNonce         string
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

func SignChunk(secret []byte, fields ChunkAuthFields) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonicalChunkAuth(fields)))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyChunkSignature(secret []byte, fields ChunkAuthFields, signature string) bool {
	got, err := hex.DecodeString(SignChunk(secret, fields))
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func canonicalChunkAuth(fields ChunkAuthFields) string {
	// Keep this compact and explicit so sender, coordinator, and receiver sign
	// the exact same security-relevant metadata across process boundaries.
	legacy := []string{
		fields.FileID,
		fields.FileVersion,
		fields.SessionID,
		strconv.Itoa(fields.Index),
		strconv.FormatInt(fields.Offset, 10),
		strconv.FormatInt(fields.Size, 10),
		fields.Hash,
		fields.Nonce,
	}
	if fields.AuthVersion < 3 {
		return strings.Join(legacy, "\n")
	}
	values := append([]string{
		"secure-transfer-chunk-auth-v3", fields.ManifestID, fields.VerificationMode,
	}, append(legacy, strconv.FormatInt(fields.PlaintextSize, 10), fields.PlaintextHash, fields.PayloadHash, fields.AEADNonce)...)
	if fields.AuthVersion >= 4 {
		values[0] = "secure-transfer-chunk-auth-v4"
		values = append(values, fields.StorageProfile, strconv.Itoa(fields.GroupID), strconv.Itoa(fields.ShardIndex), fields.ShardRole, strconv.Itoa(fields.DataShards), strconv.Itoa(fields.ParityShards), strconv.FormatInt(fields.OriginalGroupSize, 10), strconv.FormatInt(fields.OriginalShardSize, 10), fields.GroupHash)
	}
	return strings.Join(values, "\n")
}
