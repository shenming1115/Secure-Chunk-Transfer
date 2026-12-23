package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
)

var (
	ErrTaskConflict    = errors.New("assignment identity was reused with different task content")
	ErrDedupCapacity   = errors.New("Agent task cache is full of active executions")
	ErrTaskInterrupted = errors.New("Agent task execution ended without a terminal result")
)

type assignmentKey struct {
	AgentID, FileID, FileVersion, SessionID, ManifestID, ManifestDigest string
	Index, Attempt                                                      int
	// Destination separates multi-receiver lanes that share (chunk, attempt).
	// It is constant for single-receiver transfers.
	ReceiverID, ReceiverURL string
}

type dedupEntry struct {
	digest   string
	done     chan struct{}
	result   []byte
	err      error
	finished time.Time
}

// TaskDeduplicator retains bounded terminal results and never evicts a running
// execution. Duplicates wait for the real callback to return, rather than taking
// the capability-replay rejection path while the first upload is still running.
// It is an in-process cache, not durable evidence of execution after a restart.
type TaskDeduplicator struct {
	mu         sync.Mutex
	entries    map[assignmentKey]*dedupEntry
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
}

func NewTaskDeduplicator(maxEntries int, ttl time.Duration) *TaskDeduplicator {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &TaskDeduplicator{entries: make(map[assignmentKey]*dedupEntry), maxEntries: maxEntries, ttl: ttl, now: time.Now}
}

// Execute returns an independent copy of the terminal result. reused reports a
// duplicate, including one that waited for an active execution. Cache misses
// execute run for real; they never synthesize completion or refresh old results.
func (d *TaskDeduplicator) Execute(ctx context.Context, agentID string, task protocol.ChunkTask, run func() protocol.ChunkResult) (result protocol.ChunkResult, reused bool, err error) {
	if d == nil || run == nil {
		return result, false, errors.New("Agent task deduplicator is not configured")
	}
	if err := ctx.Err(); err != nil {
		return result, false, err
	}
	if agentID == "" || task.FileID == "" || task.SessionID == "" || task.Attempt <= 0 || task.Chunk.Index < 0 || (task.AgentHint != "" && task.AgentHint != agentID) {
		return result, false, errors.New("Agent task identity is invalid")
	}
	key := assignmentKey{agentID, task.FileID, task.FileVersion, task.SessionID, task.ManifestID, task.ManifestDigest, task.Chunk.Index, task.Attempt, task.ReceiverID, task.ReceiverURL}
	digest := taskack.DigestTask(task)
	d.mu.Lock()
	d.prune(d.now())
	if existing := d.entries[key]; existing != nil {
		if existing.digest != digest {
			d.mu.Unlock()
			return result, false, ErrTaskConflict
		}
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return result, true, ctx.Err()
		case <-existing.done:
			if existing.err != nil {
				return result, true, existing.err
			}
			err = json.Unmarshal(existing.result, &result)
			return result, true, err
		}
	}
	if len(d.entries) >= d.maxEntries {
		var oldestKey assignmentKey
		var oldest *dedupEntry
		for candidateKey, candidate := range d.entries {
			if !candidate.finished.IsZero() && (oldest == nil || candidate.finished.Before(oldest.finished)) {
				oldest, oldestKey = candidate, candidateKey
			}
		}
		if oldest == nil {
			d.mu.Unlock()
			return result, false, ErrDedupCapacity
		}
		delete(d.entries, oldestKey)
	}
	entry := &dedupEntry{digest: digest, done: make(chan struct{})}
	d.entries[key] = entry
	d.mu.Unlock()
	finished := false
	defer func() {
		if !finished {
			d.mu.Lock()
			entry.err = ErrTaskInterrupted
			delete(d.entries, key)
			close(entry.done)
			d.mu.Unlock()
		}
	}()
	result = run()
	if result.AgentID != agentID || result.FileID != task.FileID || result.SessionID != task.SessionID || result.ManifestID != task.ManifestID || result.ManifestDigest != task.ManifestDigest || result.ChunkIndex != task.Chunk.Index || result.Attempt != task.Attempt || result.CapabilityToken != task.CapabilityToken || result.ReceiverID != task.ReceiverID {
		return protocol.ChunkResult{}, false, errors.New("Agent task callback returned a result for a different assignment")
	}
	switch result.Status {
	case protocol.ResultCompleted, protocol.ResultAccepted, protocol.ResultRejected, protocol.ResultFailed:
	default:
		return protocol.ChunkResult{}, false, ErrTaskInterrupted
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		return protocol.ChunkResult{}, false, err
	}
	if len(encoded) > taskack.MaxEncodedBytes {
		return protocol.ChunkResult{}, false, errors.New("Agent task terminal result exceeds cache limit")
	}
	d.mu.Lock()
	entry.result = encoded
	entry.finished = d.now()
	close(entry.done)
	d.mu.Unlock()
	finished = true
	var copy protocol.ChunkResult
	if err := json.Unmarshal(encoded, &copy); err != nil {
		return protocol.ChunkResult{}, false, err
	}
	return copy, false, nil
}

func (d *TaskDeduplicator) prune(now time.Time) {
	for key, entry := range d.entries {
		if !entry.finished.IsZero() && !now.Before(entry.finished.Add(d.ttl)) {
			delete(d.entries, key)
		}
	}
}
