package main

import (
	"bytes"
	"testing"
)

func TestPublishReplayCLIRejectsArgumentsWithoutEcho(t *testing.T) {
	for _, args := range [][]string{nil, {"-replay", "missing"}, {"-secret", "deliberate-test-value"}, {"-unknown", "deliberate-test-value"}} {
		var output bytes.Buffer
		err := publishReplay(args, &output)
		if err == nil || err.Error() != "invalid_public_replay_arguments" || output.Len() != 0 {
			t.Fatalf("invalid arguments must fail generically without output")
		}
	}
}
