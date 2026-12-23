package transfercrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

type StatusAuthFields struct {
	Version              int
	SessionID            string
	CompletedChunks      int
	TotalChunks          int
	ExpectedFinalHash    string
	ActualFinalHash      string
	FinalVerified        bool
	ManifestDigest       string
	Lifecycle            string
	VerifiedChunks       []int
	ExpiresAt            time.Time
	SatisfiedChunks      []int
	ErasureGroups        []protocol.ErasureGroupStatus
	ChunkHashNS          int64
	ChunkAuthNS          int64
	FinalHashNS          int64
	CryptoTimingComplete bool
}

func SignStatus(secret []byte, fields StatusAuthFields) string {
	mac := hmac.New(sha256.New, secret)
	values := []string{
		fields.SessionID,
		strconv.Itoa(fields.CompletedChunks),
		strconv.Itoa(fields.TotalChunks),
		fields.ExpectedFinalHash,
		fields.ActualFinalHash,
		strconv.FormatBool(fields.FinalVerified),
	}
	if fields.Version >= 2 {
		indices := append([]int(nil), fields.VerifiedChunks...)
		sort.Ints(indices)
		encoded := make([]string, len(indices))
		for i, index := range indices {
			encoded[i] = strconv.Itoa(index)
		}
		values = append([]string{"secure-transfer-status-v2"}, values...)
		values = append(values, fields.ManifestDigest, fields.Lifecycle, strings.Join(encoded, ","), fields.ExpiresAt.UTC().Format(time.RFC3339Nano))
		if fields.Version >= 3 {
			satisfied := append([]int(nil), fields.SatisfiedChunks...)
			sort.Ints(satisfied)
			encodedSatisfied := make([]string, len(satisfied))
			for i, index := range satisfied {
				encodedSatisfied[i] = strconv.Itoa(index)
			}
			values = append(values, strings.Join(encodedSatisfied, ","))
			if fields.Version >= 4 {
				groups := append([]protocol.ErasureGroupStatus(nil), fields.ErasureGroups...)
				sort.Slice(groups, func(i, j int) bool { return groups[i].GroupID < groups[j].GroupID })
				encodedGroups := make([]string, len(groups))
				for i, group := range groups {
					encodedGroups[i] = strings.Join([]string{strconv.Itoa(group.GroupID), strconv.Itoa(group.VerifiedShards), strconv.Itoa(group.RequiredShards), strconv.Itoa(group.TotalShards), strconv.FormatBool(group.Reconstructed)}, ":")
				}
				values = append(values, strings.Join(encodedGroups, ","))
			}
			if fields.Version >= 5 {
				values = append(values, "receiver-crypto-timing-v1", strconv.FormatInt(fields.ChunkHashNS, 10), strconv.FormatInt(fields.ChunkAuthNS, 10), strconv.FormatInt(fields.FinalHashNS, 10), strconv.FormatBool(fields.CryptoTimingComplete))
			}
		}
	}
	mac.Write([]byte(strings.Join(values, "\n")))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyStatusSignature(secret []byte, fields StatusAuthFields, signature string) bool {
	want, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(SignStatus(secret, fields))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}
