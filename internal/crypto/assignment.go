package transfercrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

type AssignmentAuthFields struct {
	FileID        string
	FileVersion   string
	SessionID     string
	ChunkIndex    int
	Attempt       int
	AssignedAgent string
}

func SignAssignment(secret []byte, fields AssignmentAuthFields) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(strings.Join([]string{fields.FileID, fields.FileVersion, fields.SessionID, strconv.Itoa(fields.ChunkIndex), strconv.Itoa(fields.Attempt), fields.AssignedAgent}, "\n")))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyAssignmentSignature(secret []byte, fields AssignmentAuthFields, signature string) bool {
	want, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(SignAssignment(secret, fields))
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}
