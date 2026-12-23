package metrics

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecorderWritesMachineReadableJSONL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	recorder, err := NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(Event{Type: "result", SessionID: "s", ChunkIndex: 3, Attempt: 2, AgentID: "a", Bytes: 1024}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var event Event
	if err := json.Unmarshal(data, &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "result" || event.Attempt != 2 || event.Timestamp.IsZero() || event.EventHash == "" || event.PreviousHash != "" {
		t.Fatalf("unexpected event: %+v", event)
	}
	if event.EventHash != ComputeEventHash(event) {
		t.Fatalf("event hash mismatch: %+v", event)
	}
}

func TestRecorderContinuesHashChainAndAnalyzerDetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	recorder, err := NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(Event{Type: "assignment", SessionID: "s", ChunkIndex: 0}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	recorder, err = NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(Event{Type: "final", SessionID: "s", Status: "verified"}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := AnalyzeJSONL(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !analysis.EventChainValidated || !analysis.EventChainValid || analysis.EventChainErrors != 0 {
		t.Fatalf("valid chain rejected: %+v", analysis)
	}
	data = bytes.Replace(data, []byte(`"type":"final"`), []byte(`"type":"tampered"`), 1)
	analysis, err = AnalyzeJSONL(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !analysis.EventChainValidated || analysis.EventChainValid || analysis.EventChainErrors == 0 {
		t.Fatalf("tampered chain accepted: %+v", analysis)
	}
}

func TestKeyedRecorderAndAnalyzerValidateAuditMAC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	key := []byte("audit-secret")
	recorder, err := NewRecorderWithKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := recorder.Emit(Event{Type: "result", SessionID: "s", Status: "completed", Metrics: map[string]any{"decision": map[string]any{"score": 0.75}}}); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var event Event
	if err := json.Unmarshal(bytes.TrimSpace(data), &event); err != nil {
		t.Fatal(err)
	}
	if event.AuditMAC == "" || !VerifyEventMAC(event, key) {
		t.Fatalf("audit MAC did not verify: %+v", event)
	}
	analysis, err := AnalyzeJSONLWithAuditKey(strings.NewReader(string(data)), nil, key)
	if err != nil {
		t.Fatal(err)
	}
	if !analysis.AuditMACValidated || !analysis.AuditMACValid || analysis.AuditMACErrors != 0 {
		t.Fatalf("valid audit MAC rejected: %+v", analysis)
	}
	event.Status = "rejected"
	tampered, _ := json.Marshal(event)
	analysis, err = AnalyzeJSONLWithAuditKey(strings.NewReader(string(tampered)), nil, key)
	if err != nil {
		t.Fatal(err)
	}
	if analysis.AuditMACValid || analysis.AuditMACErrors == 0 {
		t.Fatalf("tampered audit MAC accepted: %+v", analysis)
	}
}
