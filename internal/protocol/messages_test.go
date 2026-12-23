package protocol

import (
	"encoding/json"
	"testing"
)

func TestProtocolMessageJSONMarshalUnmarshal(t *testing.T) {
	task := ChunkTask{
		FileID:      "file-1",
		SessionID:   "session-1",
		Attempt:     1,
		SenderURL:   "http://sender",
		ReceiverURL: "http://receiver",
		Chunk: Chunk{
			Index:         2,
			Offset:        1024,
			Size:          512,
			BLAKE3Hash:    "hash",
			Nonce:         "nonce",
			HMACSignature: "signature",
		},
	}

	data, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}

	var decoded ChunkTask
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Chunk.Index != task.Chunk.Index || decoded.SenderURL != task.SenderURL {
		t.Fatalf("decoded task = %+v, want %+v", decoded, task)
	}

	result := ChunkResult{
		FileID:         "file-1",
		SessionID:      "session-1",
		ChunkIndex:     2,
		AgentID:        "agent-a",
		Attempt:        1,
		Status:         ResultCompleted,
		ReceiverStatus: string(ResultAccepted),
		DurationMS:     42,
	}
	data, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}

	var decodedResult ChunkResult
	if err := json.Unmarshal(data, &decodedResult); err != nil {
		t.Fatal(err)
	}
	if decodedResult.Status != ResultCompleted || decodedResult.ReceiverStatus != string(ResultAccepted) {
		t.Fatalf("decoded result = %+v", decodedResult)
	}
}

func TestTargetedTaskSubjectSanitizesAgentID(t *testing.T) {
	got := TargetedTaskSubject("agent.one / east")
	want := "transfer.task.agent_one___east"
	if got != want {
		t.Fatalf("targeted subject = %q, want %q", got, want)
	}
}
