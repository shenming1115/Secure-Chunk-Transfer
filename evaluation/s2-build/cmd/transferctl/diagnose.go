package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

// This is a read-only entry to the same authenticated saved-state projection as
// console replay. Errors are bounded codes; private paths and secrets are never
// serialized into the diagnosis.
func runDiagnose(args []string) {
	fs := flag.NewFlagSet("diagnose", flag.ExitOnError)
	var state, secretFile, coordinator, agent, receiver string
	fs.StringVar(&state, "state", "", "one existing trusted batch-state directory")
	fs.StringVar(&secretFile, "secret-file", "", "existing private authentication secret file (or TRANSFER_SECRET environment)")
	fs.StringVar(&coordinator, "coordinator-keyring", "", "trusted Coordinator public keyring")
	fs.StringVar(&agent, "agent-public-keyring", "", "trusted Agent public keyring")
	fs.StringVar(&receiver, "receiver-evidence-public-keyring", "", "trusted Receiver evidence public keyring")
	_ = fs.Parse(args)
	if state == "" || fs.NArg() != 0 {
		fatal(fmt.Errorf("diagnose_requires_one_state"))
	}
	secret, err := configutil.LoadSecret("", secretFile, "TRANSFER_SECRET")
	if err != nil {
		fatal(fmt.Errorf("diagnose_authentication_unavailable"))
	}
	defer clear(secret)
	security := batch.SecurityOptions{}
	for _, item := range []struct {
		path string
		ring **identity.Keyring
	}{{coordinator, &security.CoordinatorKeys}, {agent, &security.AgentKeys}, {receiver, &security.ReceiverEvidenceKeys}} {
		if item.path != "" {
			*item.ring, err = identity.Load(item.path)
			if err != nil {
				fatal(fmt.Errorf("diagnose_trusted_keys_unavailable"))
			}
		}
	}
	catalog, err := transferctl.NewReplayCatalog(transferctl.ReplayOptions{Root: state, Secret: secret, Security: security})
	fatal(err)
	defer catalog.Close()
	runs := catalog.List(context.Background())
	if len(runs) != 1 {
		fatal(fmt.Errorf("diagnose_requires_one_saved_batch"))
	}
	page, err := catalog.Page(context.Background(), runs[0].ID, transferctl.ConsoleReplayQuery{})
	fatal(err)
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	fatal(encoder.Encode(page.Diagnosis))
}
