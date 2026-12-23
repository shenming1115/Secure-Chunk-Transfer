package sender

import (
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestSenderReturnsCorrectByteRange(t *testing.T) {
	path := writeSample(t, []byte("abcdefghijklmnopqrstuvwxyz"))
	s, err := NewServer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	req := httptest.NewRequest(http.MethodGet, "/chunk?offset=5&size=4", nil)
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Body.String(); got != "fghi" {
		t.Fatalf("body = %q, want fghi", got)
	}
}

func TestSenderRejectsOutOfRangeRequest(t *testing.T) {
	path := writeSample(t, []byte("abc"))
	s, err := NewServer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	req := httptest.NewRequest(http.MethodGet, "/chunk?offset=2&size=2", nil)
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("status = %d, want 416", rec.Code)
	}
}

func TestSenderRejectsOverflowRangeRequest(t *testing.T) {
	path := writeSample(t, []byte("abc"))
	s, err := NewServer(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	req := httptest.NewRequest(http.MethodGet, "/chunk?offset=1&size="+strconv.FormatInt(math.MaxInt64, 10), nil)
	rec := httptest.NewRecorder()

	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("status = %d, want 416", rec.Code)
	}
}

func writeSample(t *testing.T, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := io.Copy(io.Discard, f); err != nil {
		t.Fatal(err)
	}

	return path
}
