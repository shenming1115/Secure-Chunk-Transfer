// Command s2-hashbench measures chunk hashing throughput for the S2
// supplementary study (CP1 objective 3, section 3.7): BLAKE3 as the project
// uses it (github.com/zeebo/blake3, this module's go.mod) on its default path,
// with AVX2 disabled, and in pure Go, against SHA-256 (crypto/sha256), for
// 64 KiB, 256 KiB, 1 MiB and 4 MiB chunks.
//
// Method (schema s2-hashbench-v2, review item B13):
//   - every digest is folded into a package-level sink, so no hash call can be
//     optimised away;
//   - three variants per algorithm: "oneshot-hot" (Sum256 on one buffer that
//     stays in cache), "oneshot-cold" (Sum256 on chunks taken at rotating
//     offsets of a pool larger than the last-level cache) and
//     "stream-receiver" (the Receiver's chunk path, internal/receiver/store.go:
//     New() and io.Copy, which hands the hasher 32 KiB writes; rotating
//     offsets as in "oneshot-cold");
//   - BLAKE3 and SHA-256 run interleaved in the same process, ABAB: each
//     repeat measures BLAKE3 then SHA-256, so slow drift of the host affects
//     both; the per-repeat ratio is reported;
//   - the pure-Go BLAKE3 path must be clearly slower than the default path on
//     a CPU with SSE4.1, otherwise the environment variables did not take
//     effect and the report is marked failed (exit status 3).
//
// zeebo/blake3 selects its SIMD path once, at process start, from cpuid and the
// BLAKE3_DISABLE_AVX2 / BLAKE3_DISABLE_SSE41 / BLAKE3_PUREGO environment
// variables, so each BLAKE3 path runs in its own child process of this binary.
// The program only reads /proc and hashes in memory; it changes no setting and
// writes only the report (stdout, and -out when given).
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/cpuid/v2"
	"github.com/zeebo/blake3"
)

const schema = "s2-hashbench-v2"

// puregoMaxRatio: on a CPU with SSE4.1 the pure-Go BLAKE3 path must reach at
// most this fraction of the default path's median throughput (oneshot-hot),
// at every chunk size.
const puregoMaxRatio = 0.8

type path struct {
	Name string            `json:"name"`
	Env  map[string]string `json:"env"`
}

var paths = []path{
	{"blake3-default", map[string]string{}},
	{"blake3-no-avx2", map[string]string{"BLAKE3_DISABLE_AVX2": "1"}},
	{"blake3-purego", map[string]string{"BLAKE3_PUREGO": "1"}},
}

type variant struct {
	Name   string
	Cold   bool // rotating offsets over the pool
	Stream bool // New() + io.Copy with 32 KiB writes
}

var variants = []variant{
	{"oneshot-hot", false, false},
	{"oneshot-cold", true, false},
	{"stream-receiver", true, true},
}

// sink receives every digest; reported at the end so the hashing is observable.
var sink [32]byte

func fold(d [32]byte) {
	for i := range sink {
		sink[i] ^= d[i]
	}
}

// readerOnly and writerOnly hide WriterTo / ReaderFrom so io.Copy uses its own
// 32 KiB buffer, as it does in the Receiver (io.LimitReader into
// io.MultiWriter, neither of which implements those interfaces).
type readerOnly struct{ io.Reader }
type writerOnly struct{ io.Writer }

func blake3Oneshot(b []byte) [32]byte { return blake3.Sum256(b) }
func sha256Oneshot(b []byte) [32]byte { return sha256.Sum256(b) }

func blake3Stream(b []byte) [32]byte {
	h := blake3.New()
	if _, err := io.Copy(writerOnly{h}, readerOnly{bytes.NewReader(b)}); err != nil {
		panic(err)
	}
	var d [32]byte
	h.Sum(d[:0])
	return d
}

func sha256Stream(b []byte) [32]byte {
	h := sha256.New()
	if _, err := io.Copy(writerOnly{h}, readerOnly{bytes.NewReader(b)}); err != nil {
		panic(err)
	}
	var d [32]byte
	h.Sum(d[:0])
	return d
}

type measurement struct {
	Algorithm      string    `json:"algorithm"`
	Path           string    `json:"path"`
	Variant        string    `json:"variant"`
	ChunkBytes     int       `json:"chunk_bytes"`
	PoolBytes      int       `json:"pool_bytes"` // 0 for oneshot-hot
	Repeats        int       `json:"repeats"`
	ItersPerRepeat int       `json:"iterations_per_repeat"`
	MiBPerSecond   []float64 `json:"mib_per_second"`
	MedianMiBps    float64   `json:"median_mib_per_second"`
	MedianNsChunk  float64   `json:"median_ns_per_chunk"`
	// Effective BLAKE3 features in this process, mirroring
	// zeebo/blake3/internal/consts (cpuid and the environment variables). The
	// purego assertion checks that they took effect.
	BLAKE3UsesAVX2  bool `json:"blake3_uses_avx2"`
	BLAKE3UsesSSE41 bool `json:"blake3_uses_sse41"`
}

// pair is one interleaved BLAKE3 / SHA-256 comparison in one child process.
type pair struct {
	Path        string      `json:"path"`
	Variant     string      `json:"variant"`
	ChunkBytes  int         `json:"chunk_bytes"`
	Order       string      `json:"order"`
	BLAKE3      measurement `json:"blake3"`
	SHA256      measurement `json:"sha256"`
	Ratios      []float64   `json:"blake3_over_sha256_per_repeat"`
	MedianRatio float64     `json:"median_blake3_over_sha256"`
}

type childResult struct {
	Path  string `json:"path"`
	Pairs []pair `json:"pairs"`
	Sink  string `json:"sink"`
}

type assertion struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass, fail, not_applicable
	Detail string `json:"detail"`
}

type report struct {
	Schema       string            `json:"schema"`
	UTC          string            `json:"utc"`
	Hostname     string            `json:"hostname"`
	Kernel       string            `json:"kernel"`
	CPUModel     string            `json:"cpu_model"`
	CPUFeatures  map[string]bool   `json:"cpu_features"`
	ProcFlags    string            `json:"proc_cpuinfo_flags"`
	LogicalCPUs  int               `json:"logical_cpus"`
	GOMAXPROCS   int               `json:"gomaxprocs"`
	GoVersion    string            `json:"go_version"`
	GOARCH       string            `json:"goarch"`
	BuildSetting map[string]string `json:"build_settings"`
	BLAKE3       string            `json:"blake3_module"`
	Sizes        []int             `json:"chunk_bytes"`
	PoolBytes    int               `json:"pool_bytes"`
	Window       string            `json:"measurement_window"`
	Repeats      int               `json:"repeats"`
	Children     []childResult     `json:"children"`
	Assertions   []assertion       `json:"assertions"`
	Passed       bool              `json:"passed"`
	Note         string            `json:"note"`
}

func main() {
	child := flag.String("child", "", "internal: run one path in this process")
	sizesFlag := flag.String("sizes", "65536,262144,1048576,4194304", "chunk sizes in bytes")
	poolBytes := flag.Int("pool-bytes", 64<<20, "pool for the rotating-offset variants (larger than the last-level cache)")
	window := flag.Duration("window", 200*time.Millisecond, "time per repeat per algorithm")
	repeats := flag.Int("repeats", 15, "interleaved repeats per comparison (median reported)")
	out := flag.String("out", "", "also write the JSON report to this file")
	flag.Parse()
	sizes, err := parseSizes(*sizesFlag)
	if err != nil {
		fail(err)
	}
	if err := checkPool(sizes, *poolBytes); err != nil {
		fail(err)
	}
	if *repeats < 3 {
		fail(fmt.Errorf("-repeats must be at least 3"))
	}
	if *child != "" {
		res := runPath(*child, sizes, *poolBytes, *window, *repeats)
		if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
			fail(err)
		}
		return
	}
	r := header(sizes, *poolBytes, *window, *repeats)
	self, err := os.Executable()
	if err != nil {
		fail(err)
	}
	for _, p := range paths {
		cmd := exec.Command(self, "-child", p.Name, "-sizes", *sizesFlag, "-pool-bytes", strconv.Itoa(*poolBytes),
			"-window", window.String(), "-repeats", strconv.Itoa(*repeats))
		cmd.Env = childEnv(p.Env)
		cmd.Stderr = os.Stderr
		raw, err := cmd.Output()
		if err != nil {
			fail(fmt.Errorf("%s: %w", p.Name, err))
		}
		var part childResult
		if err := json.Unmarshal(raw, &part); err != nil {
			fail(fmt.Errorf("%s: %w", p.Name, err))
		}
		r.Children = append(r.Children, part)
	}
	r.Assertions = []assertion{puregoAssertion(r.Children, sizes, cpuid.CPU.Has(cpuid.SSE4))}
	r.Passed = true
	for _, a := range r.Assertions {
		if a.Status == "fail" {
			r.Passed = false
		}
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fail(err)
	}
	data = append(data, '\n')
	os.Stdout.Write(data)
	if *out != "" {
		if err := os.WriteFile(*out, data, 0o600); err != nil {
			fail(err)
		}
	}
	printTable(os.Stderr, r)
	if !r.Passed {
		os.Exit(3)
	}
}

func parseSizes(s string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid size %q", part)
		}
		out = append(out, n)
	}
	return out, nil
}

// checkPool requires at least four slots of the largest chunk in the pool.
func checkPool(sizes []int, pool int) error {
	for _, s := range sizes {
		if pool/s < 4 {
			return fmt.Errorf("-pool-bytes %d holds fewer than 4 chunks of %d bytes", pool, s)
		}
	}
	return nil
}

// offset returns where iteration i reads its chunk: 0 for a hot variant, else
// the next whole-chunk slot of the pool, cycling.
func offset(i, size, pool int, cold bool) int {
	if !cold {
		return 0
	}
	return (i % (pool / size)) * size
}

// childEnv removes every BLAKE3_* variable inherited from the parent before
// applying the path's own settings.
func childEnv(set map[string]string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "BLAKE3_") {
			env = append(env, kv)
		}
	}
	for k, v := range set {
		env = append(env, k+"="+v)
	}
	return env
}

func runPath(name string, sizes []int, pool int, window time.Duration, repeats int) childResult {
	avx2 := cpuid.CPU.Has(cpuid.AVX2) && os.Getenv("BLAKE3_DISABLE_AVX2") == "" && os.Getenv("BLAKE3_PUREGO") == ""
	sse41 := cpuid.CPU.Has(cpuid.SSE4) && os.Getenv("BLAKE3_DISABLE_SSE41") == "" && os.Getenv("BLAKE3_PUREGO") == ""
	buf := make([]byte, pool)
	rand.New(rand.NewSource(26110201)).Read(buf)
	res := childResult{Path: name}
	for _, size := range sizes {
		for _, v := range variants {
			b3, sh := blake3Oneshot, sha256Oneshot
			if v.Stream {
				b3, sh = blake3Stream, sha256Stream
			}
			res.Pairs = append(res.Pairs, measurePair(name, v, buf, size, window, repeats, b3, sh, avx2, sse41))
		}
	}
	res.Sink = hex.EncodeToString(sink[:])
	return res
}

type timed struct {
	hash  func([]byte) [32]byte
	iters int
}

func (t timed) run(buf []byte, size int, cold bool) time.Duration {
	pool := len(buf)
	start := time.Now()
	for i := 0; i < t.iters; i++ {
		off := offset(i, size, pool, cold)
		fold(t.hash(buf[off : off+size]))
	}
	return time.Since(start)
}

// calibrate picks the iteration count that makes one repeat last about one
// window.
func calibrate(hash func([]byte) [32]byte, buf []byte, size int, cold bool, window time.Duration) int {
	t := timed{hash, 1}
	t.run(buf, size, cold)
	for {
		elapsed := t.run(buf, size, cold)
		if elapsed >= window/4 || t.iters >= 1<<24 {
			return max(int(float64(t.iters)*float64(window)/float64(max(elapsed, time.Microsecond))), 1)
		}
		t.iters *= 2
	}
}

func measurePair(pathName string, v variant, buf []byte, size int, window time.Duration, repeats int, b3, sh func([]byte) [32]byte, avx2, sse41 bool) pair {
	poolUsed := 0
	if v.Cold {
		poolUsed = len(buf)
	}
	a := timed{b3, calibrate(b3, buf, size, v.Cold, window)}
	b := timed{sh, calibrate(sh, buf, size, v.Cold, window)}
	ma := measurement{Algorithm: "blake3", Path: pathName, Variant: v.Name, ChunkBytes: size, PoolBytes: poolUsed, Repeats: repeats, ItersPerRepeat: a.iters, BLAKE3UsesAVX2: avx2, BLAKE3UsesSSE41: sse41}
	mb := measurement{Algorithm: "sha256", Path: "go-crypto-sha256", Variant: v.Name, ChunkBytes: size, PoolBytes: poolUsed, Repeats: repeats, ItersPerRepeat: b.iters}
	var nsA, nsB, ratios []float64
	for r := 0; r < repeats; r++ { // ABAB: BLAKE3, SHA-256, BLAKE3, SHA-256, ...
		ea := a.run(buf, size, v.Cold)
		eb := b.run(buf, size, v.Cold)
		ta := mibps(size, a.iters, ea)
		tb := mibps(size, b.iters, eb)
		ma.MiBPerSecond = append(ma.MiBPerSecond, ta)
		mb.MiBPerSecond = append(mb.MiBPerSecond, tb)
		nsA = append(nsA, float64(ea.Nanoseconds())/float64(a.iters))
		nsB = append(nsB, float64(eb.Nanoseconds())/float64(b.iters))
		ratios = append(ratios, ta/tb)
	}
	ma.MedianMiBps, ma.MedianNsChunk = median(ma.MiBPerSecond), median(nsA)
	mb.MedianMiBps, mb.MedianNsChunk = median(mb.MiBPerSecond), median(nsB)
	return pair{Path: pathName, Variant: v.Name, ChunkBytes: size, Order: "ABAB (blake3 first)", BLAKE3: ma, SHA256: mb, Ratios: ratios, MedianRatio: median(ratios)}
}

func mibps(size, iters int, elapsed time.Duration) float64 {
	return float64(size) * float64(iters) / max(elapsed, time.Nanosecond).Seconds() / (1 << 20)
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// puregoAssertion checks that BLAKE3_PUREGO took effect: with SSE4.1 present,
// blake3-purego must stay at or below puregoMaxRatio of blake3-default
// (oneshot-hot) at every chunk size.
func puregoAssertion(children []childResult, sizes []int, hasSSE41 bool) assertion {
	a := assertion{Name: fmt.Sprintf("blake3-purego <= %.2f x blake3-default (oneshot-hot, every size)", puregoMaxRatio)}
	if !hasSSE41 {
		a.Status, a.Detail = "not_applicable", "CPU has no SSE4.1: the default path is pure Go as well"
		return a
	}
	find := func(path string, size int) (float64, bool) {
		for _, c := range children {
			for _, p := range c.Pairs {
				if c.Path == path && p.Variant == "oneshot-hot" && p.ChunkBytes == size {
					return p.BLAKE3.MedianMiBps, true
				}
			}
		}
		return 0, false
	}
	var parts []string
	a.Status = "pass"
	for _, size := range sizes {
		def, ok1 := find("blake3-default", size)
		pg, ok2 := find("blake3-purego", size)
		if !ok1 || !ok2 || def <= 0 {
			a.Status = "fail"
			parts = append(parts, fmt.Sprintf("%d: missing measurement", size))
			continue
		}
		ratio := pg / def
		if ratio > puregoMaxRatio {
			a.Status = "fail"
		}
		parts = append(parts, fmt.Sprintf("%d: %.3f", size, ratio))
	}
	a.Detail = "purego/default median ratio by chunk size: " + strings.Join(parts, ", ")
	return a
}

func header(sizes []int, pool int, window time.Duration, repeats int) report {
	host, _ := os.Hostname()
	r := report{Schema: schema, UTC: time.Now().UTC().Format(time.RFC3339), Hostname: host, Kernel: readTrim("/proc/sys/kernel/osrelease"),
		CPUModel: cpuid.CPU.BrandName, LogicalCPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), GoVersion: runtime.Version(), GOARCH: runtime.GOARCH,
		Sizes: sizes, PoolBytes: pool, Window: window.String(), Repeats: repeats, BuildSetting: map[string]string{},
		CPUFeatures: map[string]bool{"sse4.1": cpuid.CPU.Has(cpuid.SSE4), "sse4.2": cpuid.CPU.Has(cpuid.SSE42), "avx": cpuid.CPU.Has(cpuid.AVX),
			"avx2": cpuid.CPU.Has(cpuid.AVX2), "avx512f": cpuid.CPU.Has(cpuid.AVX512F), "sha-ni": cpuid.CPU.Has(cpuid.SHA)},
		Note: "BLAKE3 paths are process-wide (zeebo/blake3 internal/consts): blake3-default uses AVX2 for multi-chunk hashing when the CPU has it and SSE4.1 for compression; without AVX2 the default path compresses with SSE4.1 and hashes chunks in pure Go; blake3-purego uses no SIMD. Go's crypto/sha256 uses SHA-NI or AVX2/SSSE3 when the CPU has them. SHA-256 is measured in every child, interleaved with that child's BLAKE3 path. Single-threaded, in memory, no I/O. Reported as measured, whichever algorithm is faster."}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "GOAMD64", "-trimpath", "vcs.revision", "vcs.modified", "CGO_ENABLED":
				r.BuildSetting[s.Key] = s.Value
			}
		}
		for _, d := range info.Deps {
			if d.Path == "github.com/zeebo/blake3" {
				r.BLAKE3 = d.Path + " " + d.Version
			}
		}
	}
	r.ProcFlags = cpuinfoFlags()
	return r
}

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func cpuinfoFlags() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("flags")) {
			if i := bytes.IndexByte(line, ':'); i >= 0 {
				return strings.TrimSpace(string(line[i+1:]))
			}
		}
	}
	return ""
}

func printTable(w *os.File, r report) {
	fmt.Fprintf(w, "\n%s | %s | GOMAXPROCS %d | %s | pool %d MiB\n", r.Hostname, r.CPUModel, r.GOMAXPROCS, r.BLAKE3, r.PoolBytes>>20)
	fmt.Fprintf(w, "%-15s %-16s %9s %13s %13s %9s\n", "path", "variant", "chunk", "BLAKE3 MiB/s", "SHA256 MiB/s", "ratio")
	for _, c := range r.Children {
		for _, p := range c.Pairs {
			fmt.Fprintf(w, "%-15s %-16s %9d %13.1f %13.1f %9.2f\n", p.Path, p.Variant, p.ChunkBytes, p.BLAKE3.MedianMiBps, p.SHA256.MedianMiBps, p.MedianRatio)
		}
	}
	for _, a := range r.Assertions {
		fmt.Fprintf(w, "assertion %s: %s (%s)\n", a.Status, a.Name, a.Detail)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "s2-hashbench:", err)
	os.Exit(1)
}
