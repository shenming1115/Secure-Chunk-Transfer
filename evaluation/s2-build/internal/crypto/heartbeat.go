package transfercrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"github.com/capstone/secure-transfer/internal/protocol"
)

func SignHeartbeat(key []byte, heartbeat protocol.AgentHeartbeat) string {
	copyValue := heartbeat
	copyValue.Signature = ""
	copyValue.AgentSignature = ""
	copyValue.Capabilities = append([]string(nil), heartbeat.Capabilities...)
	copyValue.ReplicaChunks = append([]int(nil), heartbeat.ReplicaChunks...)
	sort.Strings(copyValue.Capabilities)
	sort.Ints(copyValue.ReplicaChunks)
	canonical, _ := json.Marshal(copyValue)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("secure-transfer-agent-heartbeat-v2\n"))
	mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyHeartbeat(key []byte, heartbeat protocol.AgentHeartbeat) bool {
	if len(key) == 0 || heartbeat.Signature == "" {
		return false
	}
	want, err := hex.DecodeString(heartbeat.Signature)
	if err != nil {
		return false
	}
	got, _ := hex.DecodeString(SignHeartbeat(key, heartbeat))
	return hmac.Equal(got, want)
}
