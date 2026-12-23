package metrics

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Event struct {
	Timestamp    time.Time      `json:"timestamp"`
	Type         string         `json:"type"`
	TraceID      string         `json:"trace_id,omitempty"`
	FileID       string         `json:"file_id,omitempty"`
	FileVersion  string         `json:"file_version,omitempty"`
	AssignmentID string         `json:"assignment_id,omitempty"`
	ReceiptID    string         `json:"receipt_id,omitempty"`
	GroundTruth  string         `json:"ground_truth,omitempty"`
	SessionID    string         `json:"session_id,omitempty"`
	ChunkIndex   int            `json:"chunk_index,omitempty"`
	Attempt      int            `json:"attempt,omitempty"`
	AgentID      string         `json:"agent_id,omitempty"`
	Status       string         `json:"status,omitempty"`
	Reason       string         `json:"reason,omitempty"`
	DurationMS   int64          `json:"duration_ms,omitempty"`
	Bytes        int64          `json:"bytes,omitempty"`
	Metrics      map[string]any `json:"metrics,omitempty"`
	PreviousHash string         `json:"previous_event_hash,omitempty"`
	EventHash    string         `json:"event_hash,omitempty"`
	AuditMAC     string         `json:"audit_mac,omitempty"`
}

type Recorder struct {
	mu           sync.Mutex
	file         *os.File
	enc          *json.Encoder
	previousHash string
	auditKey     []byte
}

func NewRecorder(path string) (*Recorder, error) {
	return newRecorder(path, nil)
}

// NewRecorderWithKey adds a keyed MAC to every event. The hash chain protects
// ordering and the MAC provides a trusted transfer-secret root.
func NewRecorderWithKey(path string, auditKey []byte) (*Recorder, error) {
	return newRecorder(path, auditKey)
}

func newRecorder(path string, auditKey []byte) (*Recorder, error) {
	if path == "" {
		return &Recorder{}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	previousHash, err := lastEventHash(path)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Recorder{file: f, enc: json.NewEncoder(f), previousHash: previousHash, auditKey: append([]byte(nil), auditKey...)}, nil
}

func (r *Recorder) Emit(event Event) error {
	if r == nil || r.file == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	event.PreviousHash = r.previousHash
	event.EventHash = ComputeEventHash(event)
	if len(r.auditKey) > 0 {
		event.AuditMAC = ComputeEventMAC(event, r.auditKey)
	}
	if err := r.enc.Encode(event); err != nil {
		return err
	}
	r.previousHash = event.EventHash
	return r.file.Sync()
}

func (r *Recorder) Close() error {
	if r == nil || r.file == nil {
		return nil
	}
	return r.file.Close()
}

// ComputeEventHash returns the SHA-256 digest of the event excluding its own
// hash. JSON encoding is deterministic for map keys, making the value portable
// across the recorder and offline analyzer.
func ComputeEventHash(event Event) string {
	event.EventHash = ""
	event.AuditMAC = ""
	data := canonicalEventJSON(event)
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])
}

// ComputeEventMAC authenticates the event with the audit key, excluding the
// MAC field itself while retaining the event hash and all other fields.
func ComputeEventMAC(event Event, key []byte) string {
	if len(key) == 0 {
		return ""
	}
	event.AuditMAC = ""
	data := canonicalEventJSON(event)
	macValue := hmac.New(sha256.New, deriveAuditKey(key))
	_, _ = macValue.Write(data)
	return fmt.Sprintf("%x", macValue.Sum(nil))
}

func deriveAuditKey(transferKey []byte) []byte {
	macValue := hmac.New(sha256.New, transferKey)
	_, _ = macValue.Write([]byte("secure-transfer/audit-events/v1"))
	return macValue.Sum(nil)
}

func canonicalEventJSON(event Event) []byte {
	data, _ := json.Marshal(event)
	// Normalize through interface{} so nested structs and maps have the same
	// representation after a JSONL round trip (the analyzer decodes maps).
	var normalized any
	if err := json.Unmarshal(data, &normalized); err == nil {
		if canonical, err := json.Marshal(normalized); err == nil {
			return canonical
		}
	}
	return data
}

func VerifyEventMAC(event Event, key []byte) bool {
	if event.AuditMAC == "" || len(key) == 0 {
		return false
	}
	want := ComputeEventMAC(event, key)
	return hmac.Equal([]byte(want), []byte(event.AuditMAC))
}

func lastEventHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 4<<20)
	last := ""
	for scanner.Scan() {
		var event Event
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			return "", fmt.Errorf("decode existing event log: %w", err)
		}
		last = event.EventHash
	}
	if err := scanner.Err(); err != nil && err != io.EOF {
		return "", err
	}
	return last, nil
}
