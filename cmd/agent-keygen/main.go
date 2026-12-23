package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
)

func main() {
	agentID := flag.String("agent-id", "", "stable Agent identity")
	keyID := flag.String("key-id", "", "unique public key ID")
	privateOut := flag.String("private-out", "", "new private-key file (exclusive create)")
	keyringOut := flag.String("keyring-out", "", "new versioned public keyring file (exclusive create)")
	validFor := flag.Duration("valid-for", 30*24*time.Hour, "key validity interval")
	activationDelay := flag.Duration("activation-delay", 0, "optional future activation delay")
	flag.Parse()
	if *agentID == "" || *keyID == "" || *privateOut == "" || *keyringOut == "" || *validFor <= 0 {
		log.Fatal("-agent-id, -key-id, -private-out, -keyring-out and positive -valid-for are required")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	activated := time.Now().UTC().Add(*activationDelay)
	file := identity.File{Version: identity.KeyringVersion, Generation: 1, Keys: []identity.PublicKeyRecord{{KeyID: *keyID, AgentID: *agentID, PublicKey: base64.RawStdEncoding.EncodeToString(publicKey), ActivatedAt: activated, ExpiresAt: activated.Add(*validFor), Status: identity.KeyActive}}}
	keyringJSON, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := writeExclusive(*privateOut, []byte(transfercrypto.EncodeAgentPrivateKey(privateKey)+"\n"), 0o600); err != nil {
		log.Fatal(err)
	}
	if err := writeExclusive(*keyringOut, append(keyringJSON, '\n'), 0o600); err != nil {
		_ = os.Remove(*privateOut)
		log.Fatal(err)
	}
	fmt.Printf("created Agent key files for agent_id=%s key_id=%s; private key material was not printed\n", *agentID, *keyID)
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	remove := true
	defer func() {
		_ = f.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	remove = false
	return nil
}
