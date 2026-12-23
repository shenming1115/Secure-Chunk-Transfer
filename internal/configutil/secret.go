package configutil

import (
	"errors"
	"os"
	"strings"
)

func LoadSecret(flagValue, filePath, environmentName string) ([]byte, error) {
	value := strings.TrimSpace(flagValue)
	if value == "" && filePath != "" {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		value = strings.TrimSpace(string(data))
	}
	if value == "" && environmentName != "" {
		value = strings.TrimSpace(os.Getenv(environmentName))
	}
	if value == "" {
		return nil, errors.New("secret is required via flag, secret file, or environment")
	}
	return []byte(value), nil
}
