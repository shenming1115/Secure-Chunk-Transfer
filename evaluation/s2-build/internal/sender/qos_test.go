package sender

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestSharedPayloadCapAllowsTinyHTTPRangeDuringLargeStreams(t *testing.T) {
	s, err := NewServerWithOptions(writeSample(t, make([]byte, 20000)), ServerOptions{RateBytesPerSecond: 1000, RateBurstBytes: 40})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/chunk?offset=0&size=10000", nil)
			resp, e := server.Client().Do(req)
			if e == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}()
	}
	time.Sleep(60 * time.Millisecond)
	tinyCtx, tinyCancel := context.WithTimeout(context.Background(), time.Second)
	defer tinyCancel()
	start := time.Now()
	req, _ := http.NewRequestWithContext(tinyCtx, http.MethodGet, server.URL+"/chunk?offset=10000&size=7", nil)
	resp, err := server.Client().Do(req)
	if err != nil {
		cancel()
		wg.Wait()
		t.Fatal(err)
	}
	data, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)
	cancel()
	wg.Wait()
	if err != nil || len(data) != 7 || resp.StatusCode != http.StatusOK {
		t.Fatalf("tiny HTTP read=%d status=%d err=%v", len(data), resp.StatusCode, err)
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("tiny HTTP range starved behind large streams: %s", elapsed)
	}
}

func TestSenderRejectsNegativeRateConfiguration(t *testing.T) {
	if _, err := NewServerWithOptions(writeSample(t, []byte("x")), ServerOptions{RateBytesPerSecond: -1}); err == nil {
		t.Fatal("negative rate accepted")
	}
}
