package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

func TestAgentMapsReceiverAcceptedResponseToCompletedResult(t *testing.T) {
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("abc"))
	}))
	defer sender.Close()

	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		receipt := testReceipt(protocol.ResultAccepted, "")
		_ = json.NewEncoder(w).Encode(receiver.UploadResponse{
			Status:     protocol.ResultAccepted,
			ChunkIndex: 0,
			Receipt:    receipt,
		})
	}))
	defer recv.Close()

	result := NewWorker("agent-a", sender.Client()).ProcessTask(context.Background(), testTask(sender.URL, recv.URL))
	if result.Status != protocol.ResultCompleted {
		t.Fatalf("status = %s, want completed", result.Status)
	}
	if result.ReceiverStatus != string(protocol.ResultAccepted) {
		t.Fatalf("receiver status = %q, want accepted", result.ReceiverStatus)
	}
	if result.CompletedAt.IsZero() {
		t.Fatal("expected completed timestamp to be set")
	}
	if result.Receipt == nil || result.Receipt.Signature != "receiver-signature" {
		t.Fatalf("receipt = %+v, want forwarded receiver receipt", result.Receipt)
	}
}

func TestAgentMapsReceiverRejectedResponseToRejectedResultWithReason(t *testing.T) {
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("abc"))
	}))
	defer sender.Close()

	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		receipt := testReceipt(protocol.ResultRejected, string(protocol.RejectInvalidHMAC))
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(receiver.UploadResponse{
			Status:     protocol.ResultRejected,
			ChunkIndex: 0,
			Reason:     string(protocol.RejectInvalidHMAC),
			Receipt:    receipt,
		})
	}))
	defer recv.Close()

	result := NewWorker("agent-a", sender.Client()).ProcessTask(context.Background(), testTask(sender.URL, recv.URL))
	if result.Status != protocol.ResultRejected {
		t.Fatalf("status = %s, want rejected", result.Status)
	}
	if result.ReceiverReason != string(protocol.RejectInvalidHMAC) {
		t.Fatalf("receiver reason = %q, want invalid_hmac", result.ReceiverReason)
	}
}

func TestAgentFailsWhenReceiverResponseHasNoReceipt(t *testing.T) {
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("abc"))
	}))
	defer sender.Close()

	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(receiver.UploadResponse{
			Status:     protocol.ResultAccepted,
			ChunkIndex: 0,
		})
	}))
	defer recv.Close()

	result := NewWorker("agent-a", sender.Client()).ProcessTask(context.Background(), testTask(sender.URL, recv.URL))
	if result.Status != protocol.ResultFailed {
		t.Fatalf("status = %s, want failed", result.Status)
	}
}

func TestAgentForgeCompletedFaultPublishesMissingReceiptResult(t *testing.T) {
	worker := NewWorkerWithFaults("forged-agent", nil, NewFaultInjector(FaultConfig{
		ForgeCompletedRate: 1,
	}, 1))

	result := worker.ProcessTask(context.Background(), testTask("http://sender.invalid", "http://receiver.invalid"))
	if result.Status != protocol.ResultCompleted {
		t.Fatalf("status = %s, want completed", result.Status)
	}
	if result.Receipt != nil {
		t.Fatalf("receipt = %+v, want nil forged receipt", result.Receipt)
	}
}

func testTask(senderURL, receiverURL string) protocol.ChunkTask {
	return protocol.ChunkTask{
		FileID:      "file-1",
		SessionID:   "session-1",
		Attempt:     1,
		SenderURL:   senderURL,
		ReceiverURL: receiverURL,
		Chunk: protocol.Chunk{
			Index:         0,
			Offset:        0,
			Size:          3,
			BLAKE3Hash:    "hash",
			Nonce:         "nonce",
			HMACSignature: "signature",
		},
	}
}

func testReceipt(status protocol.ChunkResultStatus, reason string) *protocol.Receipt {
	return &protocol.Receipt{
		FileID:     "file-1",
		SessionID:  "session-1",
		ChunkIndex: 0,
		Status:     string(status),
		Reason:     reason,
		Nonce:      "nonce",
		BLAKE3Hash: "hash",
		Signature:  "receiver-signature",
	}
}
