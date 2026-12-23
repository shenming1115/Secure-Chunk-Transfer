package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/receiver"
)

func main() {
	receiverURL := flag.String("receiver", "http://localhost:9001", "receiver base URL")
	manifestPath := flag.String("manifest", "", "authenticated transfer manifest")
	secret := flag.String("secret", "", "shared HMAC secret")
	secretFile := flag.String("secret-file", "", "HMAC secret file; TRANSFER_SECRET is fallback")
	flag.Parse()
	if *manifestPath == "" {
		log.Fatal("-manifest is required")
	}
	m, err := manifest.Load(*manifestPath)
	if err != nil {
		log.Fatal(err)
	}
	key, err := configutil.LoadSecret(*secret, *secretFile, "TRANSFER_SECRET")
	if err != nil {
		log.Fatal(err)
	}
	endpoint, err := url.Parse(strings.TrimRight(*receiverURL, "/") + "/status")
	if err != nil {
		log.Fatal(err)
	}
	q := endpoint.Query()
	q.Set("session_id", m.SessionID)
	endpoint.RawQuery = q.Encode()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(endpoint.String())
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("receiver status HTTP %d", resp.StatusCode)
	}
	var status receiver.SessionStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		log.Fatal(err)
	}
	fields := status.AuthFields()
	if !transfercrypto.VerifyStatusSignature(key, fields, status.Signature) || status.ManifestDigest != manifest.IdentityDigest(m) {
		log.Fatal("receiver status signature or manifest identity is invalid")
	}
	out, _ := json.MarshalIndent(status, "", "  ")
	fmt.Fprintln(os.Stdout, string(out))
}
