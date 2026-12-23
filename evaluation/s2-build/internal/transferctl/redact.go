package transferctl

import (
	"fmt"
	"strings"
)

func ShortID(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= 16 {
		return value
	}
	return value[:8] + "…" + value[len(value)-6:]
}

func sensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, marker := range []string{"secret", "private", "token", "capability", "envelope", "signature", "audit_mac", "payload", "ciphertext", "data_key", "password"} {
		if strings.Contains(k, marker) {
			return true
		}
	}
	return false
}

// RedactMap recursively removes credential-bearing fields. It intentionally
// returns a new map so rendering can never mutate decoded runtime evidence.
func RedactMap(input map[string]any) map[string]any {
	out := make(map[string]any)
	for key, value := range input {
		if sensitiveKey(key) {
			continue
		}
		switch typed := value.(type) {
		case map[string]any:
			out[key] = RedactMap(typed)
		case []any:
			items := make([]any, 0, len(typed))
			for _, item := range typed {
				if nested, ok := item.(map[string]any); ok {
					items = append(items, RedactMap(nested))
				} else {
					items = append(items, item)
				}
			}
			out[key] = items
		default:
			out[key] = value
		}
	}
	return out
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 180 {
		message = message[:180] + "…"
	}
	return strings.ReplaceAll(message, "\n", " ")
}

func safeReason(s string) string {
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 32 {
			return -1
		}
		return r
	}, s)
}

func stringify(value any) string { return safeReason(fmt.Sprint(value)) }
