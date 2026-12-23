package main

import (
	"strings"
	"testing"
	"time"
)

func TestSessionRoundThreeSourcesAndAuthFlags(t *testing.T) {
	base := []string{"-events", "events.jsonl", "-checkpoint-dir", "checkpoint", "-control-token-file", "private-token-file"}
	c, err := parseSessionFlags(base)
	if err != nil || c.sessionTTL != 8*time.Hour || c.sessionIdle != 2*time.Hour {
		t.Fatalf("session defaults %+v %v", c, err)
	}
	for _, args := range [][]string{
		{"-replay-zip", "public.zip"},
		{"-replay-zip", "public.zip", "-secret-file", "audit-file"},
		{"-follow-dir", "base", "-control-token-file", "file"},
		append(append([]string{}, base...), "-session-ttl", "24h", "-session-idle-timeout", "1s"),
		append(append([]string{}, base...), "-listen", "[::1]:8788"),
	} {
		if _, err := parseSessionFlags(args); err != nil {
			t.Errorf("valid mode rejected: %v", err)
		}
	}
	for _, args := range [][]string{
		{"-follow-dir", "base"},
		{"-replay", "base"},
		{"-replay-zip", "public.zip", "-replay", "other"},
		{"-replay-zip", "public.zip", "-receivers", "r1=http://127.0.0.1:1"},
		{"-replay-zip", "public.zip", "-hosts-file", "external.json"},
		{"-follow-dir", "base", "-control-token-file", "file", "-receipt-file", "external.json"},
		append(append([]string{}, base...), "-session-ttl", "0"),
		append(append([]string{}, base...), "-session-ttl", "25h"),
		append(append([]string{}, base...), "-session-idle-timeout", "-1s"),
		append(append([]string{}, base...), "-session-idle-timeout", "25h"),
		{"-replay-zip", "public.zip", "-listen", "0.0.0.0:8788"},
		{"-replay-zip", "public.zip", "-token", "INLINE_TOKEN_MUST_NOT_ECHO"},
	} {
		if _, err := parseSessionFlags(args); err == nil {
			t.Error("invalid mode accepted")
		} else if strings.Contains(err.Error(), "INLINE_TOKEN") {
			t.Error("argument leaked")
		}
	}
}
