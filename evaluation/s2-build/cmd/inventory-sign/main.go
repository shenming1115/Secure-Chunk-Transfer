package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func main() {
	in := flag.String("in", "", "unsigned trusted inventory JSON")
	out := flag.String("out", "", "new authenticated inventory JSON (exclusive create)")
	secret := flag.String("secret", "", "inventory HMAC secret")
	secretFile := flag.String("secret-file", "", "inventory HMAC secret file; TRANSFER_INVENTORY_SECRET fallback")
	flag.Parse()
	if *in == "" || *out == "" || *in == *out {
		log.Fatal("distinct -in and -out are required")
	}
	secretBytes, err := configutil.LoadSecret(*secret, *secretFile, "TRANSFER_INVENTORY_SECRET")
	if err != nil {
		log.Fatal(err)
	}
	b, err := os.ReadFile(*in)
	if err != nil {
		log.Fatal(err)
	}
	var file scheduler.InventoryFile
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		log.Fatal(err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		log.Fatal("inventory must contain exactly one JSON value")
	}
	file.Signature = ""
	if err := scheduler.SignInventoryFile(&file, secretBytes); err != nil {
		log.Fatal(err)
	}
	encoded, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	remove := true
	defer func() {
		_ = f.Close()
		if remove {
			_ = os.Remove(*out)
		}
	}()
	if _, err := f.Write(append(encoded, '\n')); err != nil {
		log.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}
	remove = false
	fmt.Printf("created authenticated inventory generation=%d agents=%d; authentication key was not printed\n", file.Generation, len(file.Agents))
}
