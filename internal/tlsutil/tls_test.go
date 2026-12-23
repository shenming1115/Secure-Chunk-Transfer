package tlsutil

import "testing"

func TestTLSConfigurationRejectsPartialOrMissingIdentity(t *testing.T) {
	if _, err := HTTPClient("", "client.crt", "", "", 0); err == nil {
		t.Fatal("partial client identity accepted")
	}
	if _, err := ServerTLSConfig("", true); err == nil {
		t.Fatal("mTLS enabled without client CA")
	}
	if config, err := ServerTLSConfig("", false); err != nil || config.MinVersion == 0 {
		t.Fatalf("basic TLS config: %+v %v", config, err)
	}
}
