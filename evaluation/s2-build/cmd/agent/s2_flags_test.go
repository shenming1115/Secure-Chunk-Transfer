package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/capstone/secure-transfer/internal/agent"
)

func TestS2InjectionFlagsDefaultIsOff(t *testing.T) {
	opened, err := s2InjectionFlags{}.open("agent-a")
	if err != nil {
		t.Fatal(err)
	}
	defer opened.close()
	var config agent.FaultConfig
	opened.apply(&config, s2InjectionFlags{})
	if config.StaleContentRate != 0 || config.StaleContent != nil || config.StaleBundleRate != 0 || config.StaleBundle != nil || config.MetadataTamperField != "" || config.RateLimit != nil || config.Log != nil {
		t.Fatalf("default flags enabled an S2 injection: %+v", config)
	}
}

func TestS2InjectionFlagsRejectHalfConfiguredInjections(t *testing.T) {
	cases := map[string]s2InjectionFlags{
		"stale content file without rate": {staleContentFile: "old.bin"},
		"stale content rate without file": {staleContentRate: 0.1},
		"stale bundle rate without files": {staleBundleRate: 0.1},
		"stale bundle manifest only":      {staleBundleManifest: "old.json", staleBundleRate: 0.1},
		"rate above one":                  {staleContentFile: "old.bin", staleContentRate: 1.5},
		"unknown metadata field":          {metadataTamperField: "nonce"},
		"rate limit without burst":        {rateLimitBPS: 1024},
		"burst without rate limit":        {rateLimitBurst: 1024},
		"negative rate limit":             {rateLimitBPS: -1, rateLimitBurst: 1},
	}
	for name, flags := range cases {
		if err := flags.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, field := range []string{"", "offset", "index", "size", "file_version", "session"} {
		if err := (s2InjectionFlags{metadataTamperField: field}).validate(); err != nil {
			t.Errorf("metadata field %q rejected: %v", field, err)
		}
	}
}

func TestS2FaultLogFileIsPrivateAndAppended(t *testing.T) {
	path := filepath.Join(t.TempDir(), "faults.jsonl")
	opened, err := s2InjectionFlags{faultLog: path}.open("agent-a")
	if err != nil {
		t.Fatal(err)
	}
	var config agent.FaultConfig
	opened.apply(&config, s2InjectionFlags{faultLog: path})
	if config.Log == nil {
		t.Fatal("fault log not enabled")
	}
	opened.close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 && filepath.Separator == '/' {
		t.Fatalf("fault log mode = %v, want 0600", mode)
	}
}
