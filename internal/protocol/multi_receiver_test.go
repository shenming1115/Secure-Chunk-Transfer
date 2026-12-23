package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSingleReceiverMessagesOmitReceiverID(t *testing.T) {
	task, err := json.Marshal(ChunkTask{FileID: "f", SessionID: "s", ReceiverURL: "http://r"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(ChunkResult{FileID: "f", SessionID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range [][]byte{task, result} {
		if strings.Contains(string(encoded), "receiver_id") {
			t.Fatalf("single-receiver message must not carry receiver_id: %s", encoded)
		}
	}
}

func TestMultiReceiverIDRoundTrip(t *testing.T) {
	data, err := json.Marshal(ChunkTask{FileID: "f", SessionID: "s", ReceiverURL: "http://r2", ReceiverID: "r2"})
	if err != nil {
		t.Fatal(err)
	}
	var task ChunkTask
	if err := json.Unmarshal(data, &task); err != nil || task.ReceiverID != "r2" {
		t.Fatalf("task receiver_id round trip failed: %v %+v", err, task)
	}
	data, err = json.Marshal(ChunkResult{FileID: "f", ReceiverID: "r2"})
	if err != nil {
		t.Fatal(err)
	}
	var result ChunkResult
	if err := json.Unmarshal(data, &result); err != nil || result.ReceiverID != "r2" {
		t.Fatalf("result receiver_id round trip failed: %v %+v", err, result)
	}
}
