package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/protocol"
)

// S2 injections. Every field below is off at its zero value, and an injection
// whose rate is zero never draws from the fault RNG, so existing seeded fault
// sequences are unchanged.

// Metadata fields -metadata-tamper-field can modify. "" and "offset" keep the
// formal behaviour (Offset++).
var metadataTamperFields = map[string]bool{"": true, "offset": true, "index": true, "size": true, "file_version": true, "session": true}

// ValidMetadataTamperField reports whether field is a supported tamper target.
func ValidMetadataTamperField(field string) bool { return metadataTamperFields[field] }

// StaleBundle is a previous version's authenticated manifest and its bytes: an
// Agent holding an old backup copy submits it in place of the current chunk.
type StaleBundle struct {
	Manifest *manifest.Manifest
	Data     io.ReaderAt
}

// FaultLog records each injection that actually happened, one JSON line per
// injection. It is written for analysis only: nothing in it is sent to the
// Coordinator or the Receiver, and recording never draws from the fault RNG.
type FaultLog struct {
	mu    sync.Mutex
	w     io.Writer
	agent string
	now   func() time.Time
}

// FaultLogEntry is one injection. Chunk and Attempt identify the task the
// Coordinator assigned, not the metadata the Agent submitted.
type FaultLogEntry struct {
	Timestamp time.Time `json:"ts"`
	AgentID   string    `json:"agent_id"`
	Kind      string    `json:"kind"`
	Field     string    `json:"field,omitempty"`
	SessionID string    `json:"session_id"`
	Chunk     int       `json:"chunk"`
	Attempt   int       `json:"attempt"`
}

func NewFaultLog(w io.Writer, agentID string) *FaultLog {
	return &FaultLog{w: w, agent: agentID, now: time.Now}
}

// OpenFaultLog appends to path, creating it with mode 0600.
func OpenFaultLog(path, agentID string) (*FaultLog, *os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return NewFaultLog(f, agentID), f, nil
}

// Record writes one entry; a nil log records nothing. A write error is
// returned to the caller to log; it never changes the injection.
func (l *FaultLog) Record(kind, field string, task protocol.ChunkTask) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	line, err := json.Marshal(FaultLogEntry{Timestamp: l.now().UTC(), AgentID: l.agent, Kind: kind, Field: field, SessionID: task.SessionID, Chunk: task.Chunk.Index, Attempt: task.Attempt})
	if err != nil {
		return err
	}
	_, err = l.w.Write(append(line, '\n'))
	return err
}

func (f *FaultInjector) record(kind, field string, task protocol.ChunkTask) {
	if f == nil || f.config.Log == nil {
		return
	}
	if err := f.config.Log.Record(kind, field, task); err != nil {
		fmt.Fprintf(os.Stderr, "fault log write failed: %v\n", err)
	}
}

// RecordDrop logs a task the Agent dropped by fault injection.
func (f *FaultInjector) RecordDrop(task protocol.ChunkTask) { f.record("drop", "", task) }

func (f *FaultInjector) ShouldStaleBundle() bool { return f.decide(f.config.StaleBundleRate) }

func (f *FaultInjector) ShouldStaleContent() bool { return f.decide(f.config.StaleContentRate) }

// rateLimited reports whether downloads go through the token bucket.
func (f *FaultInjector) rateLimited() bool {
	return f != nil && f.config.RateLimit != nil
}

// staleBundleUpload returns the previous version's authenticated metadata and
// bytes for the task's chunk index, or ok=false when the old version has no
// such chunk.
func (b *StaleBundle) upload(task protocol.ChunkTask) (protocol.ChunkTask, []byte, bool) {
	if b == nil || b.Manifest == nil || task.Chunk.Index < 0 || task.Chunk.Index >= len(b.Manifest.Chunks) {
		return task, nil, false
	}
	old := b.Manifest.Chunks[task.Chunk.Index]
	data := make([]byte, old.Size)
	if n, err := b.Data.ReadAt(data, old.Offset); int64(n) != old.Size || (err != nil && err != io.EOF) {
		return task, nil, false
	}
	stale := task
	stale.FileID, stale.FileVersion, stale.SessionID = b.Manifest.FileID, b.Manifest.FileVersion, b.Manifest.SessionID
	stale.ManifestID, stale.ManifestDigest = b.Manifest.ManifestID, manifest.IdentityDigest(b.Manifest)
	stale.Chunk = old
	return stale, data, true
}

// staleContent reads the previous version's bytes at the current chunk's
// offset and size; ok=false when the old file is too short.
func staleContent(r io.ReaderAt, chunk protocol.Chunk) ([]byte, bool) {
	data := make([]byte, chunk.Size)
	n, err := r.ReadAt(data, chunk.Offset)
	return data, int64(n) == chunk.Size && (err == nil || err == io.EOF)
}

// tamperMetadata applies -metadata-tamper-field to the upload metadata.
func tamperMetadata(task protocol.ChunkTask, field string) protocol.ChunkTask {
	switch field {
	case "index":
		task.Chunk.Index++
	case "size":
		task.Chunk.Size++
	case "file_version":
		task.FileVersion += "-tampered"
	case "session":
		task.SessionID += "-tampered"
	default:
		task.Chunk.Offset++
	}
	return task
}
