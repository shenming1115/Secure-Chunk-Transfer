package receiver

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/capstone/secure-transfer/internal/erasure"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

const (
	DefaultMaxTransferBytes    = int64(1 << 30)
	DefaultMaxTemporaryBytes   = int64(2 << 30)
	DefaultMaxConcurrentWrites = 4
	DefaultMinFreeDiskBytes    = int64(64 << 20)
	resourceMetadataBytes      = uint64(64 << 10)
)

var (
	ErrTransferLimit        = errors.New("receiver transfer size limit exceeded")
	ErrTemporaryLimit       = errors.New("receiver temporary storage budget exceeded")
	ErrConcurrentWriteLimit = errors.New("receiver concurrent write limit reached")
)

// ResourceLimits uses bounded defaults for zero values. Negative values are
// invalid; zero never disables a guard. MaxTransferBytes applies per manifest;
// temporary bytes and concurrent writes are shared by every attached Store.
type ResourceLimits struct {
	MaxTransferBytes    int64
	MaxTemporaryBytes   int64
	MaxConcurrentWrites int
	MinFreeDiskBytes    int64
}

type resourceReservation struct {
	target    string
	bytes     uint64
	remaining uint64
	active    bool
}

// ResourceBudget coordinates admission across all files served by one Receiver.
// Reservations include the complete planned staging/shard set and remain charged
// after Close: closing a Store does not remove its recoverable files. Reopening
// the same target replaces that reservation, rather than charging it twice.
type ResourceBudget struct {
	mu        sync.Mutex
	limits    ResourceLimits
	stores    map[string]*resourceReservation
	reserved  uint64
	temporary uint64
	writes    int
}

func NewResourceBudget(limits ResourceLimits) (*ResourceBudget, error) {
	if limits.MaxTransferBytes < 0 || limits.MaxTemporaryBytes < 0 || limits.MaxConcurrentWrites < 0 || limits.MinFreeDiskBytes < 0 {
		return nil, errors.New("receiver resource limits must not be negative")
	}
	if limits.MaxTransferBytes == math.MaxInt64 {
		return nil, errors.New("receiver maximum transfer size exceeds safe recovery bound")
	}
	if limits.MaxTransferBytes == 0 {
		limits.MaxTransferBytes = DefaultMaxTransferBytes
	}
	if limits.MaxTemporaryBytes == 0 {
		limits.MaxTemporaryBytes = DefaultMaxTemporaryBytes
	}
	if limits.MaxConcurrentWrites == 0 {
		limits.MaxConcurrentWrites = DefaultMaxConcurrentWrites
	}
	if limits.MinFreeDiskBytes == 0 {
		limits.MinFreeDiskBytes = DefaultMinFreeDiskBytes
	}
	return &ResourceBudget{limits: limits, stores: make(map[string]*resourceReservation)}, nil
}

// ValidateManifests refuses an impossible aggregate plan before batch setup
// creates staging files. Existing retained extras are checked again per Store.
func (b *ResourceBudget) ValidateManifests(maxChunk int64, manifests ...*manifest.Manifest) error {
	if maxChunk == 0 {
		maxChunk = 128 << 20
	}
	if maxChunk < 0 || maxChunk > math.MaxInt64-(1<<20) {
		return errors.New("maximum chunk size exceeds safe request bound")
	}
	var total, maxStream uint64
	for _, m := range manifests {
		if m == nil {
			return errors.New("manifest must not be nil")
		}
		base, stream, err := manifestResources(m, b.limits.MaxTransferBytes, maxChunk)
		if err != nil {
			return err
		}
		metadata, err := estimateLedgerBytes(m)
		if err != nil {
			return err
		}
		if metadata > math.MaxUint64/3 {
			return ErrTemporaryLimit
		}
		base, err = addResourceBytes(base, 3*metadata)
		if err != nil {
			return err
		}
		total, err = addResourceBytes(total, base)
		if err != nil {
			return err
		}
		if stream > maxStream {
			maxStream = stream
		}
	}
	total, err := addResourceBytes(total, maxStream)
	if err != nil {
		return err
	}
	if total > uint64(b.limits.MaxTemporaryBytes) {
		return ErrTemporaryLimit
	}
	return nil
}

// CheckDiskReserve applies the free-space floor to batch preflight before
// stores are attached. It performs no allocation.
func (b *ResourceBudget) CheckDiskReserve(path string, required uint64, check func(string, uint64) error) error {
	need, err := addResourceBytes(required, uint64(b.limits.MinFreeDiskBytes))
	if err != nil {
		return err
	}
	return check(path, need)
}

func addResourceBytes(a, b uint64) (uint64, error) {
	if b > math.MaxUint64-a {
		return 0, errors.New("receiver resource byte count overflow")
	}
	return a + b, nil
}

func (b *ResourceBudget) reserve(path string, size, stream uint64) (*resourceReservation, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	total := b.reserved
	if old := b.stores[abs]; old != nil {
		if old.active {
			return nil, errors.New("receiver resource budget already has an active target")
		}
		total -= old.bytes
	}
	for _, amount := range []uint64{size, b.temporary, stream} {
		total, err = addResourceBytes(total, amount)
		if err != nil {
			return nil, err
		}
	}
	if total > uint64(b.limits.MaxTemporaryBytes) {
		return nil, ErrTemporaryLimit
	}
	r := &resourceReservation{target: abs, bytes: size, remaining: size, active: true}
	b.reserved = total - b.temporary - stream
	b.stores[abs] = r
	return r, nil
}

func (b *ResourceBudget) finish(r *resourceReservation, actual uint64, known bool) {
	if r == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stores[r.target] != r {
		return
	}
	r.active = false
	r.remaining = 0
	if known {
		b.reserved -= r.bytes
		b.reserved += actual
		r.bytes = actual
	}
}

func (b *ResourceBudget) published(r *resourceReservation, staging uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stores[r.target] != r {
		return
	}
	r.remaining = 0
	if staging <= r.bytes {
		r.bytes -= staging
		b.reserved -= staging
	}
}

func (s *Store) finishResources() {
	actual, err := s.existingResourceFootprint()
	s.resources.finish(s.resourceReservation, actual, err == nil)
}

// Closing retains actual recoverable bytes, while releasing unwritten planned
// capacity. No quota path deletes retained evidence or unrelated files.
func (s *Store) existingResourceFootprint() (uint64, error) {
	var total uint64
	if info, err := os.Lstat(s.partialPath); err == nil {
		if !info.Mode().IsRegular() {
			return 0, ErrTemporaryLimit
		}
		total = uint64(info.Size())
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	entries, err := os.ReadDir(filepath.Dir(s.outPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), s.streamTemporaryPrefix()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return 0, err
		}
		if !info.Mode().IsRegular() {
			return 0, ErrTemporaryLimit
		}
		total, err = addResourceBytes(total, uint64(info.Size()))
		if err != nil {
			return 0, err
		}
	}
	root := s.outPath + ".verified-shards"
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if errors.Is(walkErr, os.ErrNotExist) && path == root {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return ErrTemporaryLimit
		}
		total, err = addResourceBytes(total, uint64(info.Size()))
		return err
	})
	if err != nil {
		return 0, err
	}
	metadata, err := s.metadataResourceExtras(true)
	if err != nil {
		return 0, err
	}
	return addResourceBytes(total, metadata)
}

func readBoundedShard(path string, expected int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > expected {
		return nil, ErrTemporaryLimit
	}
	return io.ReadAll(io.LimitReader(f, expected+1))
}

func (b *ResourceBudget) diskRequiredLocked(extra uint64) (uint64, error) {
	total := uint64(b.limits.MinFreeDiskBytes)
	for _, amount := range []uint64{resourceMetadataBytes, b.temporary, extra} {
		var err error
		total, err = addResourceBytes(total, amount)
		if err != nil {
			return 0, err
		}
	}
	for _, r := range b.stores {
		if !r.active {
			continue
		}
		var err error
		total, err = addResourceBytes(total, r.remaining)
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (b *ResourceBudget) checkSpace(r *resourceReservation, path string, remaining, stream uint64, check func(string, uint64) error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r.remaining = remaining
	need, err := b.diskRequiredLocked(stream)
	if err != nil {
		return err
	}
	return check(path, need)
}

// Admission is fail-fast and happens before reading any streamed body. The
// extra byte is the oversize probe used by the bounded streaming copy.
func (b *ResourceBudget) beginWrite(path string, temporary uint64, check func(string, uint64) error) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.writes >= b.limits.MaxConcurrentWrites {
		return nil, ErrConcurrentWriteLimit
	}
	total, err := addResourceBytes(b.reserved, b.temporary)
	if err == nil {
		total, err = addResourceBytes(total, temporary)
	}
	if err != nil {
		return nil, err
	}
	if total > uint64(b.limits.MaxTemporaryBytes) {
		return nil, ErrTemporaryLimit
	}
	if temporary > 0 {
		need, err := b.diskRequiredLocked(temporary)
		if err != nil {
			return nil, err
		}
		if err := check(path, need); err != nil {
			return nil, err
		}
	}
	b.writes++
	b.temporary += temporary
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.writes--
		b.temporary -= temporary
	}, nil
}

// manifestResources also bounds write extents for callers that construct a
// Manifest directly instead of passing through manifest.LoadWithLimits.
func manifestResources(m *manifest.Manifest, maxTransfer, maxChunk int64) (base, stream uint64, err error) {
	if m.TotalFileSize < 0 || m.TotalFileSize > maxTransfer {
		return 0, 0, ErrTransferLimit
	}
	base = uint64(m.TotalFileSize)
	if m.StorageProfile == manifest.StorageProfileErasureCoded {
		if err := (erasure.Profile{DataShards: m.ErasureCoding.DataShards, ParityShards: m.ErasureCoding.ParityShards}).Validate(); err != nil {
			return 0, 0, err
		}
	}
	var shardScratch uint64
	for _, c := range m.Chunks {
		plain := c.Size
		if m.FormatVersion >= 3 {
			plain = c.PlaintextSize
		}
		if c.Size <= 0 || c.Size > maxChunk || plain <= 0 || plain > maxChunk || c.Offset < 0 {
			return 0, 0, errors.New("receiver manifest chunk exceeds size limit")
		}
		extent := plain
		if m.StorageProfile == manifest.StorageProfileErasureCoded {
			if err := manifest.ValidateErasureChunk(m, c); err != nil {
				return 0, 0, err
			}
			extent = c.OriginalGroupSize
			base, err = addResourceBytes(base, uint64(plain))
			if err != nil {
				return 0, 0, err
			}
			if uint64(plain) > shardScratch {
				shardScratch = uint64(plain)
			}
		}
		if extent > m.TotalFileSize || c.Offset > m.TotalFileSize-extent {
			return 0, 0, errors.New("receiver manifest write extends beyond transfer size")
		}
		if uint64(c.Size)+1 > stream {
			stream = uint64(c.Size) + 1
		}
	}
	base, err = addResourceBytes(base, shardScratch)
	return base, stream, err
}

// The complete manifest bounds every chunk/nonce serialized in the ledger.
// Twice its encoding plus per-session error/identity headroom is conservative;
// both the previous ledger and its atomic replacement coexist temporarily.
func estimateLedgerBytes(manifests ...*manifest.Manifest) (uint64, error) {
	var total uint64
	for _, m := range manifests {
		data, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return 0, err
		}
		total, err = addResourceBytes(total, 2*uint64(len(data))+resourceMetadataBytes)
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (s *Store) checkLedgerSpace(bytes uint64) error {
	if bytes > uint64(s.maxLedgerBytes) {
		return ErrTemporaryLimit
	}
	s.resources.mu.Lock()
	defer s.resources.mu.Unlock()
	need, err := s.resources.diskRequiredLocked(bytes)
	if err != nil {
		return err
	}
	err = s.spaceCheck(filepath.Dir(s.ledgerPath), need)
	if err != nil {
		recordResourceRefusal(err)
	}
	return err
}

func recordResourceRefusal(err error) {
	observability.Add("receiver_resource_refusals_total", 1)
	switch {
	case errors.Is(err, ErrConcurrentWriteLimit):
		observability.Add("receiver_concurrent_write_refusals_total", 1)
	case errors.Is(err, ErrTemporaryLimit):
		observability.Add("receiver_temporary_budget_refusals_total", 1)
	case errors.Is(err, storageutil.ErrInsufficientSpace):
		observability.Add("receiver_disk_space_refusals_total", 1)
	default:
		observability.Add("receiver_resource_check_failures_total", 1)
	}
}

func (s *Store) streamTemporaryPrefix() string {
	abs, _ := filepath.Abs(s.outPath)
	if runtime.GOOS == "windows" {
		abs = strings.ToLower(abs)
	}
	return fmt.Sprintf(".receiver-upload-%x-", sha256.Sum256([]byte(abs)))
}

func (s *Store) ledgerTemporaryPrefix() string {
	return fmt.Sprintf(".receiver-ledger-%x-", sha256.Sum256([]byte(s.ledgerPath)))
}

func (s *Store) metadataResourceExtras(includeLedger bool) (uint64, error) {
	var total uint64
	entries, err := os.ReadDir(filepath.Dir(s.ledgerPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	for _, entry := range entries {
		if !(includeLedger && entry.Name() == filepath.Base(s.ledgerPath)) && !strings.HasPrefix(entry.Name(), filepath.Base(s.ledgerPath)+".pre-staging-") && !strings.HasPrefix(entry.Name(), s.ledgerTemporaryPrefix()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return 0, err
		}
		if !info.Mode().IsRegular() {
			return 0, ErrTemporaryLimit
		}
		total, err = addResourceBytes(total, uint64(info.Size()))
		if err != nil {
			return 0, err
		}
	}
	return total, nil
}

// Existing retained files are never removed by quota checks. Unexpected shard
// and target-specific upload leftovers consume budget too; expected shards are
// already charged by the manifest reservation, and oversized ones fail closed.
func (s *Store) existingResourceExtras() (uint64, error) {
	var extra uint64
	entries, err := os.ReadDir(filepath.Dir(s.outPath))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), s.streamTemporaryPrefix()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return 0, err
		}
		if !info.Mode().IsRegular() {
			return 0, errors.New("receiver upload temporary path must be regular")
		}
		extra, err = addResourceBytes(extra, uint64(info.Size()))
		if err != nil {
			return 0, err
		}
	}
	expected := make(map[string]int64)
	for id, session := range s.sessions {
		if session.manifest.StorageProfile != manifest.StorageProfileErasureCoded {
			continue
		}
		for _, c := range session.manifest.Chunks {
			expected[s.erasureShardPath(id, c.GroupID, c.ShardIndex)] = c.PlaintextSize
		}
	}
	root := s.outPath + ".verified-shards"
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if errors.Is(walkErr, os.ErrNotExist) && path == root {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("receiver shard path must be regular")
		}
		if size, known := expected[path]; known {
			if info.Size() > size {
				return ErrTemporaryLimit
			}
			return nil
		}
		extra, err = addResourceBytes(extra, uint64(info.Size()))
		return err
	})
	if err != nil {
		return 0, err
	}
	metadata, err := s.metadataResourceExtras(false)
	if err != nil {
		return 0, err
	}
	return addResourceBytes(extra, metadata)
}
