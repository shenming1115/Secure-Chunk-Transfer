package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/capstone/secure-transfer/internal/transferctl"
)

func publishReplay(args []string, output io.Writer) error {
	var replay, destination, secretPath, receipt, hosts, readOnly string
	fs := flag.NewFlagSet("publish-replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&replay, "replay", "", "private recorded session directory")
	fs.StringVar(&destination, "out", "", "new public bundle directory")
	fs.StringVar(&secretPath, "secret-file", "", "private local audit authentication file")
	fs.StringVar(&receipt, "receipt-file", "", "optional local scenario observation")
	fs.StringVar(&hosts, "hosts-file", "", "optional local OS metadata")
	fs.StringVar(&readOnly, "read-only-file", "", "optional local OS observation")
	if fs.Parse(args) != nil || fs.NArg() != 0 || replay == "" || destination == "" || secretPath == "" {
		return errors.New("invalid_public_replay_arguments")
	}
	key, err := readSessionSecret(secretPath)
	if err != nil {
		return errors.New("public_replay_authentication_file_unavailable")
	}
	defer clear(key)
	opts := transferctl.SessionOptions{ReplayDir: replay, Secret: key, ReceiptPath: receipt, HostsPath: hosts, ReadOnlyPath: readOnly}
	if err := transferctl.WritePublicReplay(context.Background(), opts, destination); err != nil {
		return err
	}
	_, err = fmt.Fprintln(output, `{"ok":true,"schema":"capstone-public-replay-export-v1","original_chain":"verified","original_mac":"verified_at_export","signing_identity":"self_supplied_export_key"}`)
	return err
}

func runPublishReplay(args []string) { fatal(publishReplay(args, os.Stdout)) }
