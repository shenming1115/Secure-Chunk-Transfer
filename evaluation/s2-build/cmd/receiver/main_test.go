package main

import (
	"net/http"
	"testing"
	"time"
)

func TestReceiverHTTPServerHasSlowlorisAndHeaderGuards(t *testing.T) {
	server := receiverHTTPServer(":0", http.NewServeMux(), nil)
	if server.ReadHeaderTimeout != 5*time.Second || server.IdleTimeout != 2*time.Minute {
		t.Fatalf("unexpected server timeouts: read_header=%s idle=%s", server.ReadHeaderTimeout, server.IdleTimeout)
	}
	if server.MaxHeaderBytes != 1<<20 {
		t.Fatalf("unexpected MaxHeaderBytes: %d", server.MaxHeaderBytes)
	}
}
