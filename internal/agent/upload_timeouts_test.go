package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
)

type uploadTestTransport func(*http.Request) (*http.Response, error)

func (f uploadTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestUploadTimeoutDefaultsPreserveExistingClient(t *testing.T) {
	client := &http.Client{Timeout: 30 * time.Second}
	worker := NewWorker("honest", client)
	if worker.uploadClient() != client {
		t.Fatal("unconfigured upload no longer shares the original client")
	}
	if err := worker.ConfigureUploadTimeouts(0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if worker.Client != client || worker.uploadClient() != client || client.Transport != nil || client.Timeout != 30*time.Second {
		t.Fatal("zero flags changed the existing client or transport")
	}
	ctx, cancel := worker.uploadContext(context.Background())
	defer cancel()
	if _, exists := ctx.Deadline(); exists {
		t.Fatal("zero upload budget introduced a context deadline")
	}
	custom := &http.Client{Transport: uploadTestTransport(func(*http.Request) (*http.Response, error) { return nil, nil })}
	customWorker := NewWorker("custom", custom)
	if err := customWorker.ConfigureUploadTimeouts(0, 0, 0); err != nil || customWorker.uploadClient() != custom {
		t.Fatalf("zero flags changed a custom transport: %v", err)
	}
}

type blockedUploadSource struct {
	entered    chan struct{}
	release    chan struct{}
	closed     chan struct{}
	readOnce   sync.Once
	closeOnce  sync.Once
	earlyClose atomic.Bool
}

func (b *blockedUploadSource) Read([]byte) (int, error) {
	b.readOnce.Do(func() { close(b.entered) })
	select {
	case <-b.release:
	case <-b.closed:
	}
	return 0, io.EOF
}

func (b *blockedUploadSource) Close() error {
	select {
	case <-b.release:
	default:
		b.earlyClose.Store(true)
	}
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

func TestUploadZeroOptionsKeepOriginalStreamFailureCleanup(t *testing.T) {
	source := &blockedUploadSource{entered: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	defer source.Close()
	uploadFailed := make(chan struct{})
	uploadError := errors.New("receiver upload failed")
	client := &http.Client{Transport: uploadTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method == http.MethodGet {
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: source}, nil
		}
		readerDone := make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, req.Body)
			close(readerDone)
		}()
		<-source.entered
		_ = req.Body.Close()
		<-readerDone
		close(uploadFailed)
		return nil, uploadError
	})}
	worker := NewWorker("honest", client)
	if err := worker.ConfigureUploadTimeouts(0, 0, 0); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := worker.transferChunkStream(context.Background(), testTask("http://sender.invalid", "http://receiver.invalid"))
		result <- err
	}()
	select {
	case <-uploadFailed:
	case <-time.After(time.Second):
		close(source.release)
		t.Fatal("upload failure was not reached")
	}
	select {
	case err := <-result:
		close(source.release)
		t.Fatalf("zero options changed the old wait for the source writer: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if source.earlyClose.Load() {
		close(source.release)
		t.Fatal("zero options closed the Sender body earlier than the original path")
	}
	close(source.release)
	select {
	case err := <-result:
		if !errors.Is(err, uploadError) {
			t.Fatalf("original upload failure changed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("original stream failure did not finish after releasing the source")
	}
}

func TestUploadTimeoutConfigurationClonesOnlyUploadTransport(t *testing.T) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "pinned-host"}
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
	worker := NewWorker("honest", client)
	if err := worker.ConfigureUploadTimeouts(3*time.Second, 10*time.Second, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	upload := worker.uploadClient()
	uploadTransport := upload.Transport.(*http.Transport)
	if worker.Client != client || client.Transport != transport || upload == client || uploadTransport == transport {
		t.Fatal("upload transport was not isolated from Sender downloads")
	}
	if upload.Timeout != client.Timeout || transport.ResponseHeaderTimeout != 0 || uploadTransport.ResponseHeaderTimeout != 10*time.Second || worker.UploadTimeout != 20*time.Second {
		t.Fatal("upload timeout configuration changed the original HTTP budget")
	}
	if uploadTransport.TLSClientConfig.MinVersion != tls.VersionTLS13 || uploadTransport.TLSClientConfig.ServerName != "pinned-host" {
		t.Fatal("upload clone changed TLS verification settings")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn, err := uploadTransport.DialContext(ctx, "tcp", "127.0.0.1:1")
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("upload dial did not honor cancellation: conn=%v err=%v", conn, err)
	}
}

func TestUploadTimeoutConfigurationRejectsNegativeAndUnsupportedValues(t *testing.T) {
	for _, values := range [][3]time.Duration{{-1, 0, 0}, {0, -1, 0}, {0, 0, -1}} {
		worker := NewWorker("honest", nil)
		if err := worker.ConfigureUploadTimeouts(values[0], values[1], values[2]); err == nil || worker.UploadClient != nil || worker.UploadTimeout != 0 {
			t.Fatalf("negative timeout accepted or partially applied: %v", values)
		}
	}
	worker := NewWorker("custom", &http.Client{Transport: uploadTestTransport(func(*http.Request) (*http.Response, error) { return nil, nil })})
	if err := worker.ConfigureUploadTimeouts(time.Second, 0, 0); err == nil {
		t.Fatal("transport override silently accepted a non-HTTP transport")
	}
}

func TestUploadTimeoutDoesNotShortenSenderDownload(t *testing.T) {
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(120 * time.Millisecond)
		_, _ = w.Write([]byte("abc"))
	}))
	defer sender.Close()
	worker := NewWorker("honest", &http.Client{Timeout: time.Second})
	if err := worker.ConfigureUploadTimeouts(20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	data, _, err := worker.downloadChunk(context.Background(), testTask(sender.URL, "http://unused.invalid"))
	if err != nil || string(data) != "abc" || time.Since(started) < 100*time.Millisecond {
		t.Fatalf("Sender download acquired an upload deadline: payload=%q err=%v", data, err)
	}
}

func TestUploadHeaderTimeoutRetainsFailedEvidenceForAllUploadPaths(t *testing.T) {
	for _, mode := range []string{"stream", "cache", "buffered-fault"} {
		t.Run(mode, func(t *testing.T) {
			sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("abc")) }))
			defer sender.Close()
			release := make(chan struct{})
			recv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			defer recv.Close()
			defer close(release)
			worker := NewWorker("honest", &http.Client{Timeout: 2 * time.Second})
			task := testTask(sender.URL, recv.URL)
			if mode == "cache" {
				worker.ChunkCache = NewChunkCache(1024, time.Minute)
				task.ReceiverID = "r3"
			} else if mode == "buffered-fault" {
				worker.Faults = NewFaultInjector(FaultConfig{TamperRate: 1}, 1)
			}
			if err := worker.ConfigureUploadTimeouts(0, 60*time.Millisecond, time.Second); err != nil {
				t.Fatal(err)
			}
			result := worker.ProcessTask(context.Background(), task)
			if result.Status != protocol.ResultFailed || result.Receipt != nil || result.ReceiverStatus != "" || !strings.Contains(result.Error, "timeout awaiting response headers") {
				t.Fatalf("timeout changed Failed evidence: %+v", result)
			}
			if result.DurationMS < 40 || result.DurationMS > 1000 {
				t.Fatalf("unexpected header timeout duration: %dms", result.DurationMS)
			}
		})
	}
}

func TestUploadTotalBudgetIncludesResponseBody(t *testing.T) {
	release := make(chan struct{})
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte(`{"status":"accepted",`))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer recv.Close()
	defer close(release)
	worker := NewWorker("honest", &http.Client{Timeout: 2 * time.Second})
	if err := worker.ConfigureUploadTimeouts(0, time.Second, 90*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err := worker.uploadChunk(context.Background(), testTask("", recv.URL), []byte("abc"))
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second {
		t.Fatalf("response-body read exceeded upload budget: elapsed=%s err=%v", time.Since(started), err)
	}
}

type countedUploadConn struct {
	net.Conn
	written *atomic.Int64
}

func (c countedUploadConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	c.written.Add(int64(n))
	return n, err
}

func TestUploadTotalBudgetInterruptsBlockedRequestBodyWrite(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	release := make(chan struct{})
	accepted := make(chan net.Conn, 1)
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		// This fake Receiver accepts TCP but never reads or responds.
		accepted <- conn
		<-release
	}()
	defer func() { close(release); _ = listener.Close(); <-serverDone }()
	var written atomic.Int64
	transport := http.DefaultTransport.(*http.Transport).Clone()
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return countedUploadConn{Conn: conn, written: &written}, nil
	}
	worker := NewWorker("honest", &http.Client{Transport: transport, Timeout: 2 * time.Second})
	if err := worker.ConfigureUploadTimeouts(0, 20*time.Millisecond, 150*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("x"), 16<<20)
	task := testTask("", "http://"+listener.Addr().String())
	task.Chunk.Size = int64(len(payload))
	started := time.Now()
	_, err = worker.uploadChunk(context.Background(), task, payload)
	select {
	case <-accepted:
	default:
		t.Fatal("fake Receiver never accepted the upload")
	}
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > time.Second || written.Load() >= int64(len(payload)) {
		t.Fatalf("body write not interrupted by total context budget: elapsed=%s written=%d err=%v", time.Since(started), written.Load(), err)
	}
	t.Logf("accepted-without-reading: bytes_written=%d/%d elapsed=%s error=%v", written.Load(), len(payload), time.Since(started), err)
}

func TestStreamUploadBudgetClosesBlockedSenderBody(t *testing.T) {
	senderDone := make(chan struct{})
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(senderDone)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// Send headers, then stop producing the payload. An upload deadline
		// must also release the multipart goroutine reading this body.
		<-r.Context().Done()
	}))
	defer sender.Close()
	release := make(chan struct{})
	recv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer recv.Close()
	defer close(release)
	worker := NewWorker("honest", &http.Client{Timeout: 2 * time.Second})
	if err := worker.ConfigureUploadTimeouts(0, 0, 80*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	result := worker.ProcessTask(context.Background(), testTask(sender.URL, recv.URL))
	if result.Status != protocol.ResultFailed || time.Since(started) > time.Second || !strings.Contains(result.Error, "context deadline exceeded") {
		t.Fatalf("stream cleanup outlived upload budget: elapsed=%s result=%+v", time.Since(started), result)
	}
	select {
	case <-senderDone:
	case <-time.After(time.Second):
		t.Fatal("Sender response or multipart goroutine remained blocked")
	}
}

func TestCachedUploadBudgetStartsAfterSlowDownload(t *testing.T) {
	sender := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = w.Write([]byte("abc"))
	}))
	defer sender.Close()
	recv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = json.NewEncoder(w).Encode(receiver.UploadResponse{Status: protocol.ResultAccepted, Receipt: testReceipt(protocol.ResultAccepted, "")})
	}))
	defer recv.Close()
	worker := NewWorker("honest", &http.Client{Timeout: time.Second})
	worker.ChunkCache = NewChunkCache(1024, time.Minute)
	if err := worker.ConfigureUploadTimeouts(0, 0, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	task := testTask(sender.URL, recv.URL)
	task.ReceiverID = "r1"
	result := worker.ProcessTask(context.Background(), task)
	if result.Status != protocol.ResultCompleted || result.DurationMS < 80 {
		t.Fatalf("upload budget covered the buffered Sender download: %+v", result)
	}
}
