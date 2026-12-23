package agent

import (
	"container/list"
	"strconv"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/protocol"
)

// ChunkCache keeps recently fetched Sender payloads so one Agent serving the
// same chunk to several Receivers (multi-receiver lanes) fetches it once.
// It is bounded by bytes and age, never trusted for integrity (every
// Receiver still verifies the payload), and only used for tasks that carry a
// receiver_id, so single-receiver transfers never touch it.
type ChunkCache struct {
	mu       sync.Mutex
	maxBytes int64
	ttl      time.Duration
	now      func() time.Time
	used     int64
	order    *list.List // front = most recently used
	entries  map[string]*list.Element
	inflight map[string]*cacheFetch
	hits     int64
	misses   int64
}

type cachedChunk struct {
	key     string
	data    []byte
	chunk   protocol.Chunk
	expires time.Time
}

type cacheFetch struct {
	done  chan struct{}
	data  []byte
	chunk protocol.Chunk
	err   error
}

// NewChunkCache returns nil (caching disabled) for a non-positive budget.
func NewChunkCache(maxBytes int64, ttl time.Duration) *ChunkCache {
	if maxBytes <= 0 {
		return nil
	}
	if ttl <= 0 {
		ttl = time.Minute
	}
	return &ChunkCache{maxBytes: maxBytes, ttl: ttl, now: time.Now, order: list.New(), entries: make(map[string]*list.Element), inflight: make(map[string]*cacheFetch)}
}

// chunkCacheKey binds a payload to the exact session, manifest, Sender and
// authenticated chunk identity of the task; HMAC and capability are per task.
func chunkCacheKey(task protocol.ChunkTask) string {
	c := task.Chunk
	return task.SenderURL + "\x00" + task.SessionID + "\x00" + task.ManifestDigest + "\x00" + strconv.Itoa(c.Index) + "\x00" + strconv.FormatInt(c.Offset, 10) + "\x00" + strconv.FormatInt(c.Size, 10) + "\x00" + c.Nonce + "\x00" + c.AEADNonce
}

// Get returns the cached payload and Sender-delivered metadata for task, or
// runs fetch once for all concurrent callers of the same key.
func (c *ChunkCache) Get(task protocol.ChunkTask, fetch func() ([]byte, protocol.Chunk, error)) ([]byte, protocol.Chunk, bool, error) {
	key := chunkCacheKey(task)
	c.mu.Lock()
	now := c.now()
	if element := c.entries[key]; element != nil {
		entry := element.Value.(*cachedChunk)
		if now.Before(entry.expires) {
			c.order.MoveToFront(element)
			c.hits++
			c.mu.Unlock()
			return entry.data, entry.chunk, true, nil
		}
		c.removeLocked(element)
	}
	if pending := c.inflight[key]; pending != nil {
		c.mu.Unlock()
		<-pending.done
		if pending.err == nil {
			c.mu.Lock()
			c.hits++
			c.mu.Unlock()
		}
		return pending.data, pending.chunk, pending.err == nil, pending.err
	}
	pending := &cacheFetch{done: make(chan struct{})}
	c.inflight[key] = pending
	c.misses++
	c.mu.Unlock()

	pending.data, pending.chunk, pending.err = fetch()
	c.mu.Lock()
	delete(c.inflight, key)
	if pending.err == nil && int64(len(pending.data)) <= c.maxBytes {
		element := c.order.PushFront(&cachedChunk{key: key, data: pending.data, chunk: pending.chunk, expires: c.now().Add(c.ttl)})
		c.entries[key] = element
		c.used += int64(len(pending.data))
		for c.used > c.maxBytes {
			c.removeLocked(c.order.Back())
		}
	}
	c.mu.Unlock()
	close(pending.done)
	return pending.data, pending.chunk, false, pending.err
}

func (c *ChunkCache) removeLocked(element *list.Element) {
	entry := element.Value.(*cachedChunk)
	c.order.Remove(element)
	delete(c.entries, entry.key)
	c.used -= int64(len(entry.data))
}

// Stats reports hits, misses and cached bytes.
func (c *ChunkCache) Stats() (hits, misses, bytes int64) {
	if c == nil {
		return 0, 0, 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.misses, c.used
}
