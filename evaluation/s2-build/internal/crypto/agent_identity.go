package transfercrypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/capstone/secure-transfer/internal/protocol"
)

const AgentSignatureVersion = 1

func NewRequestID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func LoadAgentPrivateKey(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, errors.New("agent private key file is required")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(decoded) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("agent private key must be %d bytes encoded as unpadded base64", ed25519.PrivateKeySize)
	}
	return ed25519.PrivateKey(append([]byte(nil), decoded...)), nil
}

func EncodeAgentPrivateKey(key ed25519.PrivateKey) string {
	return base64.RawStdEncoding.EncodeToString(key)
}

func canonicalAgentMessage(domain string, value any) []byte {
	b, _ := json.Marshal(value)
	return append([]byte("secure-transfer/"+domain+"/v1\n"), b...)
}

func SignAgentHeartbeat(key ed25519.PrivateKey, heartbeat protocol.AgentHeartbeat) string {
	copyValue := heartbeat
	copyValue.AgentSignature = ""
	copyValue.Signature = ""
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, canonicalAgentMessage("agent-heartbeat", copyValue)))
}

func VerifyAgentHeartbeatSignature(key ed25519.PublicKey, heartbeat protocol.AgentHeartbeat) bool {
	copyValue := heartbeat
	signature := copyValue.AgentSignature
	copyValue.AgentSignature = ""
	copyValue.Signature = ""
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(key, canonicalAgentMessage("agent-heartbeat", copyValue), decoded)
}

func SignAgentResult(key ed25519.PrivateKey, result protocol.ChunkResult) string {
	copyValue := result
	copyValue.AgentSignature = ""
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, canonicalAgentMessage("agent-result", copyValue)))
}

func VerifyAgentResultSignature(key ed25519.PublicKey, result protocol.ChunkResult) bool {
	copyValue := result
	signature := copyValue.AgentSignature
	copyValue.AgentSignature = ""
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(key, canonicalAgentMessage("agent-result", copyValue), decoded)
}

func SignAgentDeliveryClaim(key ed25519.PrivateKey, claim protocol.AgentDeliveryClaim) string {
	copyValue := claim
	copyValue.Signature = ""
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, canonicalAgentMessage("agent-delivery-claim", copyValue)))
}

func VerifyAgentDeliveryClaimSignature(key ed25519.PublicKey, claim protocol.AgentDeliveryClaim) bool {
	copyValue := claim
	signature := copyValue.Signature
	copyValue.Signature = ""
	decoded, err := base64.RawURLEncoding.DecodeString(signature)
	return err == nil && ed25519.Verify(key, canonicalAgentMessage("agent-delivery-claim", copyValue), decoded)
}
