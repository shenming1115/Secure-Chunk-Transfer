package transfercrypto

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/capstone/secure-transfer/internal/protocol"
	"sort"
	"strconv"
	"strings"
)

type ReceiptAuthFields struct {
	DestinationID       string
	ReceiverKeyID       string
	ContentProof        *protocol.AgentDeliveryClaim
	ObservedPayloadHash string
	SourceAuthenticated bool
	Version             int
	FileID              string
	FileVersion         string
	SessionID           string
	Index               int
	Attempt             int
	AgentID             string
	Status              string
	Reason              string
	Nonce               string
	Hash                string
	FinalFileHash       string
	FinalFileVerified   bool
	ReconstructedGroup  int
	SatisfiedChunks     []int
}

func SignReceipt(secret []byte, fields ReceiptAuthFields) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(canonicalReceiptAuth(fields)))
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyReceiptSignature(secret []byte, fields ReceiptAuthFields, signature string) bool {
	got, err := hex.DecodeString(SignReceipt(secret, fields))
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(signature)
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func canonicalReceiptAuth(fields ReceiptAuthFields) string {
	values := []string{
		fields.FileID,
		fields.FileVersion,
		fields.SessionID,
		strconv.Itoa(fields.Index),
		strconv.Itoa(fields.Attempt),
		fields.AgentID,
		fields.Status,
		fields.Reason,
		fields.Nonce,
		fields.Hash,
		fields.FinalFileHash,
		strconv.FormatBool(fields.FinalFileVerified),
	}
	if fields.Version >= 2 {
		indices := append([]int(nil), fields.SatisfiedChunks...)
		sort.Ints(indices)
		encoded := make([]string, len(indices))
		for i, index := range indices {
			encoded[i] = strconv.Itoa(index)
		}
		values = append([]string{"secure-transfer-receipt-v2"}, values...)
		values = append(values, strconv.Itoa(fields.ReconstructedGroup), strings.Join(encoded, ","))
	}
	if fields.Version >= 3 {
		proof, _ := json.Marshal(fields.ContentProof)
		values = append([]string{"secure-transfer-receipt-v3"}, values...)
		values = append(values, fields.ObservedPayloadHash, strconv.FormatBool(fields.SourceAuthenticated), string(proof))
	}
	if fields.Version >= 4 {
		values = append([]string{"secure-transfer-receipt-v4"}, values...)
		values = append(values, fields.DestinationID, fields.ReceiverKeyID)
	}
	return strings.Join(values, "\n")
}

// Receiver identity authentication is independent of the shared transfer MAC.
func SignReceiverReceipt(key ed25519.PrivateKey, receipt protocol.Receipt) string {
	receipt.ReceiverSignature = ""
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, canonicalAgentMessage("receiver-receipt-v4", receipt)))
}
func VerifyReceiverReceipt(key ed25519.PublicKey, receipt protocol.Receipt) bool {
	sig, err := base64.RawURLEncoding.DecodeString(receipt.ReceiverSignature)
	receipt.ReceiverSignature = ""
	return err == nil && len(key) == ed25519.PublicKeySize && ed25519.Verify(key, canonicalAgentMessage("receiver-receipt-v4", receipt), sig)
}
