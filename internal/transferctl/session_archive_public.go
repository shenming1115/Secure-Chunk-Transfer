package transferctl

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
)

var sessionPublicCapability = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,80}$`)
var sessionPublicDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Public authenticators remain byte-identical. This rejects private fields in
// selected artifacts; it is not a claim that arbitrary unknown strings can be
// classified as secrets. Nothing outside the archive is inspected.
func sessionPublicValue(value any, depth int) bool {
	if depth > 32 {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		for key, item := range v {
			var clean strings.Builder
			for _, r := range strings.ToLower(key) {
				if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
					clean.WriteRune(r)
				}
			}
			n := clean.String()
			switch n {
			case "auditmac", "checkpointmac", "keyid", "agentkeyid", "senderkeyid", "receiverkeyid":
			case "keyringdigest":
				digest, ok := item.(string)
				if !ok || !sessionPublicDigest.MatchString(digest) {
					return false
				}
			case "capabilities":
				if item != nil {
					list, ok := item.([]any)
					if !ok {
						return false
					}
					for _, entry := range list {
						s, ok := entry.(string)
						if !ok || !sessionPublicCapability.MatchString(s) {
							return false
						}
					}
				}
			default:
				for _, marker := range []string{"private", "secret", "password", "passphrase", "token", "authkey", "signingkey", "datakey", "keyring", "capability"} {
					if strings.Contains(n, marker) {
						return false
					}
				}
			}
			if !sessionPublicValue(item, depth+1) {
				return false
			}
		}
	case []any:
		if len(v) > maxReplayLines*4 {
			return false
		}
		for _, item := range v {
			if !sessionPublicValue(item, depth+1) {
				return false
			}
		}
	case string:
		return !strings.Contains(v, "PRIVATE KEY-----") && !strings.Contains(v, "dev-secret")
	}
	return true
}

func sessionArchivePublicJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if replayJSONValue(decoder, 1) != nil {
		return errors.New("session_archive_public_json_invalid")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("session_archive_public_json_invalid")
	}
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var v any
	if decoder.Decode(&v) != nil || !sessionPublicValue(v, 0) {
		return errors.New("session_archive_nonpublic_content")
	}
	return nil
}

func sessionPublicArtifact(name string, data []byte) error {
	if strings.HasSuffix(name, "/events.jsonl") {
		lines := bytes.Split(data, []byte{'\n'})
		if len(lines) > maxReplayLines+1 {
			return errors.New("session_archive_event_line_limit")
		}
		for _, line := range lines {
			if len(line) == 0 {
				continue
			}
			if len(line) > 8<<20 {
				return errors.New("session_archive_event_line_limit")
			}
			if err := sessionArchivePublicJSON(line); err != nil {
				return err
			}
		}
		return nil
	}
	return sessionArchivePublicJSON(data)
}
