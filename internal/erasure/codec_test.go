package erasure

import (
	"bytes"
	"testing"
)

func TestEncodeReconstructMissingWithinBudget(t *testing.T) {
	original := []byte("bounded group including a final partial shard")
	profile := Profile{DataShards: 4, ParityShards: 2}
	shards, _, err := Encode(original, profile)
	if err != nil {
		t.Fatal(err)
	}
	for _, missing := range [][]int{{1}, {0, 4}} {
		copyShards := clone(shards)
		for _, index := range missing {
			copyShards[index] = nil
		}
		got, err := Reconstruct(copyShards, len(original), profile)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("missing=%v reconstruction failed: %v", missing, err)
		}
	}
}

func TestReconstructFailsBeyondParityBudget(t *testing.T) {
	original := []byte("cannot recover")
	p := Profile{DataShards: 4, ParityShards: 2}
	shards, _, _ := Encode(original, p)
	shards[0], shards[1], shards[2] = nil, nil, nil
	if _, err := Reconstruct(shards, len(original), p); err == nil {
		t.Fatal("reconstruction beyond parity budget succeeded")
	}
}

func clone(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		out[i] = append([]byte(nil), in[i]...)
	}
	return out
}
