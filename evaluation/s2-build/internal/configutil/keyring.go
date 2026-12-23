package configutil

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadKeyring reads a JSON object mapping key IDs to secret-file paths.
func LoadKeyring(path string) (map[string][]byte, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var files map[string]string
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, err
	}
	result := make(map[string][]byte, len(files))
	base := filepath.Dir(path)
	for keyID, secretPath := range files {
		if keyID == "" || secretPath == "" {
			return nil, fmt.Errorf("keyring contains empty key ID/path")
		}
		if !filepath.IsAbs(secretPath) {
			secretPath = filepath.Join(base, secretPath)
		}
		secret, err := os.ReadFile(secretPath)
		if err != nil {
			return nil, fmt.Errorf("key %s: %w", keyID, err)
		}
		secret = []byte(strings.TrimSpace(string(secret)))
		if len(secret) == 0 {
			return nil, fmt.Errorf("key %s is empty", keyID)
		}
		result[keyID] = secret
	}
	return result, nil
}
