package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/capstone/secure-transfer/internal/keyenvelope"
)

func main() {
	receiverID := flag.String("receiver-id", "", "stable Receiver identity")
	keyID := flag.String("key-id", "", "unique Receiver key ID")
	publicOut := flag.String("public-out", "", "new public keyring path")
	privateOut := flag.String("private-out", "", "new private keyring path")
	validFor := flag.Duration("valid-for", 30*24*time.Hour, "key validity")
	activationDelay := flag.Duration("activation-delay", 0, "optional future activation")
	flag.Parse()
	if *receiverID == "" || *keyID == "" || *publicOut == "" || *privateOut == "" || *validFor <= 0 || *publicOut == *privateOut {
		log.Fatal("distinct -public-out/-private-out, -receiver-id, -key-id, and positive -valid-for are required")
	}
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	activated := time.Now().UTC().Add(*activationDelay)
	publicRecord := keyenvelope.PublicKeyRecord{KeyID: *keyID, ReceiverID: *receiverID, PublicKey: base64.RawStdEncoding.EncodeToString(private.PublicKey().Bytes()), ActivatedAt: activated, ExpiresAt: activated.Add(*validFor), Status: keyenvelope.KeyActive}
	publicFile := keyenvelope.PublicFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PublicKeyRecord{publicRecord}}
	privateFile := keyenvelope.PrivateFile{Version: keyenvelope.KeyringVersion, Generation: 1, Keys: []keyenvelope.PrivateKeyRecord{{PublicKeyRecord: publicRecord, PrivateKey: base64.RawStdEncoding.EncodeToString(private.Bytes())}}}
	publicJSON, _ := json.MarshalIndent(publicFile, "", "  ")
	privateJSON, _ := json.MarshalIndent(privateFile, "", "  ")
	if err := writeExclusive(*privateOut, append(privateJSON, '\n'), 0o600); err != nil {
		log.Fatal(err)
	}
	if err := writeExclusive(*publicOut, append(publicJSON, '\n'), 0o600); err != nil {
		_ = os.Remove(*privateOut)
		log.Fatal(err)
	}
	fmt.Printf("created Receiver X25519 keyrings receiver_id=%s key_id=%s; private key material was not printed\n", *receiverID, *keyID)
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
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	remove = false
	return nil
}
