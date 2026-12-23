package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"math/rand"
	"testing"

	"github.com/zeebo/blake3"
)

// recordingWriter records the size of every Write it receives.
type recordingWriter struct{ sizes []int }

func (w *recordingWriter) Write(p []byte) (int, error) {
	w.sizes = append(w.sizes, len(p))
	return len(p), nil
}

func TestStreamPathUses32KiBWrites(t *testing.T) {
	data := make([]byte, 256<<10+123)
	w := &recordingWriter{}
	if _, err := io.Copy(writerOnly{w}, readerOnly{bytes.NewReader(data)}); err != nil {
		t.Fatal(err)
	}
	if len(w.sizes) != 9 {
		t.Fatalf("writes = %d, want 9 (8 x 32 KiB + tail)", len(w.sizes))
	}
	for _, s := range w.sizes[:8] {
		if s != 32<<10 {
			t.Fatalf("write of %d bytes, want 32 KiB", s)
		}
	}
	if w.sizes[8] != 123 {
		t.Fatalf("tail write = %d, want 123", w.sizes[8])
	}
}

func TestStreamDigestsMatchOneshot(t *testing.T) {
	data := make([]byte, 1<<20+7)
	rand.New(rand.NewSource(1)).Read(data)
	if blake3Stream(data) != blake3.Sum256(data) {
		t.Fatal("blake3 stream digest differs from Sum256")
	}
	if sha256Stream(data) != sha256.Sum256(data) {
		t.Fatal("sha256 stream digest differs from Sum256")
	}
}

func TestOffsetsRotateWholeChunksInsidePool(t *testing.T) {
	const size, pool = 4 << 20, 64 << 20
	seen := map[int]bool{}
	for i := 0; i < 40; i++ {
		off := offset(i, size, pool, true)
		if off%size != 0 || off+size > pool {
			t.Fatalf("iteration %d: offset %d outside pool", i, off)
		}
		seen[off] = true
	}
	if len(seen) != pool/size {
		t.Fatalf("distinct offsets = %d, want %d", len(seen), pool/size)
	}
	if offset(5, size, pool, false) != 0 {
		t.Fatal("hot variant must always read offset 0")
	}
}

func TestCheckPoolNeedsFourChunks(t *testing.T) {
	if checkPool([]int{4 << 20}, 16<<20) != nil {
		t.Fatal("16 MiB holds 4 chunks of 4 MiB")
	}
	if checkPool([]int{4 << 20}, 15<<20) == nil {
		t.Fatal("15 MiB must be refused for 4 MiB chunks")
	}
}

func TestSinkChangesWithEveryDigest(t *testing.T) {
	before := sink
	fold(blake3.Sum256([]byte("a")))
	if sink == before {
		t.Fatal("sink unchanged")
	}
}

func children(def, pg float64) []childResult {
	mk := func(path string, v float64) childResult {
		return childResult{Path: path, Pairs: []pair{{Path: path, Variant: "oneshot-hot", ChunkBytes: 65536, BLAKE3: measurement{MedianMiBps: v}}}}
	}
	return []childResult{mk("blake3-default", def), mk("blake3-no-avx2", def), mk("blake3-purego", pg)}
}

func TestPuregoAssertion(t *testing.T) {
	sizes := []int{65536}
	if a := puregoAssertion(children(1000, 400), sizes, true); a.Status != "pass" {
		t.Fatalf("clearly slower purego: %+v", a)
	}
	if a := puregoAssertion(children(1000, 950), sizes, true); a.Status != "fail" {
		t.Fatalf("purego as fast as default must fail: %+v", a)
	}
	if a := puregoAssertion(children(1000, 950), sizes, false); a.Status != "not_applicable" {
		t.Fatalf("no SSE4.1: %+v", a)
	}
	if a := puregoAssertion(children(1000, 400), []int{65536, 262144}, true); a.Status != "fail" {
		t.Fatalf("missing size must fail: %+v", a)
	}
}
