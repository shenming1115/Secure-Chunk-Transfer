package sender

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

func TestSecureSenderReturnsCiphertextAndPublicMetadataOnly(t *testing.T) {
	plaintext := []byte("UNIQUE-PLAINTEXT-CANARY-DO-NOT-LEAK")
	path := t.TempDir() + "/source.bin"
	_ = os.WriteFile(path, plaintext, 0o600)
	key, _ := transfercrypto.GenerateDataKey()
	m, err := manifest.GenerateV3(context.Background(), path, 1024, "session", "1", "key", []byte("auth-secret"), manifest.GenerateOptions{VerificationMode: manifest.VerificationMerkleRoot, DataKey: key})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewSecureServer(path, m, key)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	httpServer := httptest.NewServer(server.Handler())
	defer httpServer.Close()
	resp, err := http.Get(httpServer.URL + "/chunk?chunk_index=0")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if bytes.Contains(body, plaintext) || bytes.Contains([]byte(resp.Header.Get(protocol.ChunkMetadataHeader)), plaintext) {
		t.Fatal("plaintext leaked through Agent-facing response")
	}
	if int64(len(body)) != m.Chunks[0].Size || transfercrypto.BLAKE3Hex(body) == transfercrypto.BLAKE3Hex(plaintext) {
		t.Fatal("sender did not return encrypted payload")
	}
}
