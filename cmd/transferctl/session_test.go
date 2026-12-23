package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSessionFlagsSourcesAndLoopback(t *testing.T) {
	valid := []string{"--events", "events.jsonl", "--checkpoint-dir", "checkpoints", "--control-token-file", "token"}
	c, err := parseSessionFlags(valid)
	if err != nil || c.listen != "127.0.0.1:8788" {
		t.Fatal(c, err)
	}
	for _, bad := range [][]string{
		append(append([]string{}, valid...), "--listen", "0.0.0.0:8788"),
		append(append([]string{}, valid...), "--replay", "replay"),
		append(append([]string{}, valid...), "--secret", "INLINE-SECRET"),
		{"--replay", "saved", "--control-token-file", "token", "--receivers", "r1=http://127.0.0.1:1"},
	} {
		if _, err := parseSessionFlags(bad); err == nil {
			t.Fatalf("accepted invalid source/listener or inline credential")
		}
	}
	if _, err := parseSessionFlags([]string{"--replay", "saved", "--control-token-file", "token", "--receipt-file", "run.json"}); err != nil {
		t.Fatal(err)
	}
	metadata, err := parseSessionFlags([]string{"--replay", "saved", "--control-token-file", "token", "--hosts-file", "scenario.hosts.json", "--read-only-file", "check-receipt.json"})
	if err != nil || metadata.hosts != "scenario.hosts.json" || metadata.readOnly != "check-receipt.json" {
		t.Fatalf("public metadata flags: %+v %v", metadata, err)
	}
}

func TestSessionSecretIsOptionalAndBounded(t *testing.T) {
	t.Setenv("TRANSFER_SECRET", "must-not-be-read")
	if value, err := readSessionSecret(""); err != nil || value != nil {
		t.Fatal("environment fallback was used")
	}
	path := filepath.Join(t.TempDir(), "audit")
	if err := os.WriteFile(path, []byte("public-unit-test-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	value, err := readSessionSecret(path)
	if err != nil || string(value) != "public-unit-test-value" {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, 4097), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSessionSecret(path); err == nil {
		t.Fatal("oversize accepted")
	}
}

func TestSessionLoginTokenMustBeIndependent(t *testing.T) {
	if validateSessionCredentials([]byte("same-public-test-value"), []byte("same-public-test-value")) == nil {
		t.Fatal("shared transfer/login credential accepted")
	}
	if validateSessionCredentials(nil, []byte("login")) != nil || validateSessionCredentials([]byte("audit"), []byte("login")) != nil {
		t.Fatal("independent credentials rejected")
	}
}
