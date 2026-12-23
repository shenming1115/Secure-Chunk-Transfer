package evaluation

// Native short comparisons are separate from the historical CP2 primary-policy
// matrix. They reuse its metric encoding and descriptive statistics, while
// retaining a row for every planned attempt, including unavailable evidence.
import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/storageutil"
)

const ComparisonSchema = "native-short-comparison/v1"

var ErrComparisonBusy = errors.New("a local comparison is already running")
var ErrComparisonNotFound = errors.New("comparison job not found")
var comparisonID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var comparisonModes = []string{"fixed-concurrency", "safe-network-adaptive", "round-robin-fixed"}

type ComparisonOptions struct {
	WorkRoot, ProjectRoot, BinaryDirectory, NATSServer string
	RunTimeout                                         time.Duration
	ReadOnly                                           bool
}
type ComparisonRequest struct {
	Scenario    string `json:"scenario"`
	Seed        int64  `json:"seed"`
	Repetitions int    `json:"repetitions"`
}
type ComparisonFingerprints struct {
	SourceSHA256        string            `json:"source_sha256"`
	CodeSHA256          string            `json:"code_sha256"`
	ConfigurationSHA256 string            `json:"configuration_sha256"`
	EnvironmentSHA256   string            `json:"environment_sha256"`
	Binaries            map[string]string `json:"binaries_sha256"`
	Environment         map[string]string `json:"environment"`
}
type ComparisonConfiguration struct {
	InputSeed                 int64  `json:"input_seed"`
	HonestTaskDelayMS         int64  `json:"honest_task_delay_ms"`
	InputGenerator            string `json:"input_generator"`
	InputBytes                int64  `json:"input_bytes"`
	ChunkBytes                int64  `json:"chunk_bytes"`
	ConcurrencyCeiling        int    `json:"concurrency_ceiling"`
	PerFileCeiling            int    `json:"per_file_ceiling"`
	Agents                    int    `json:"agents"`
	WorkersPerAgent           int    `json:"workers_per_agent"`
	RateBytesPerSecond        int64  `json:"rate_bytes_per_second"`
	LeaseMS                   int64  `json:"lease_ms"`
	TickMS                    int64  `json:"tick_ms"`
	MaxAttempts               int    `json:"max_attempts"`
	RunDeadlineMS             int64  `json:"run_deadline_ms"`
	ManifestVersion           int    `json:"manifest_version"`
	SecurityProfile           string `json:"security_profile"`
	FaultTemplate             string `json:"fault_template"`
	NetworkMinimumWindow      int    `json:"network_minimum_window"`
	NetworkFeedbackIntervalMS int64  `json:"network_feedback_interval_ms"`
	NetworkFeedbackCooldownMS int64  `json:"network_feedback_cooldown_ms"`
	NetworkWarmupSamples      int    `json:"network_warmup_samples"`
}
type ComparisonExposure struct {
	ExpectedMaliciousAgents         int    `json:"expected_malicious_agents"`
	ExposedMaliciousAgents          int    `json:"exposed_malicious_agents"`
	MaliciousAssignments            int    `json:"malicious_assignments"`
	AuthenticatedSecurityRejections int    `json:"authenticated_security_rejections"`
	Assessment                      string `json:"assessment"`
}
type ComparisonAttempt struct {
	Index                          int                `json:"index"`
	Mode                           string             `json:"mode"`
	Seed                           int64              `json:"seed"`
	Repetition                     int                `json:"repetition"`
	State                          string             `json:"state"`
	Reason                         string             `json:"reason,omitempty"`
	StartedAt                      time.Time          `json:"started_at,omitempty"`
	EndedAt                        time.Time          `json:"ended_at,omitempty"`
	FinalHashVerified              bool               `json:"final_hash_verified"`
	IndependentReceiverAttestation bool               `json:"independent_receiver_attestation"`
	AuditAuthenticated             bool               `json:"audit_authenticated"`
	Assignments                    int                `json:"assignments"`
	TerminalResults                int                `json:"terminal_results"`
	FailedResults                  int                `json:"failed_results"`
	Timeouts                       int                `json:"timeouts"`
	VerifiedChunks                 int                `json:"verified_chunks"`
	TotalChunks                    int                `json:"total_chunks"`
	Exposure                       ComparisonExposure `json:"exposure"`
	Metrics                        map[string]Metric  `json:"metrics"`
	EvidenceSHA256                 string             `json:"evidence_sha256,omitempty"`
	SourceSHA256                   string             `json:"source_sha256,omitempty"`
	SelectionStrategy              string             `json:"selection_strategy"`
	AdaptiveNetwork                bool               `json:"adaptive_network"`
	EffectiveConfigurationSHA256   string             `json:"effective_configuration_sha256"`
}
type ComparisonMetricSummary struct {
	Distribution         *Distribution `json:"distribution,omitempty"`
	MeasuredAttempts     int           `json:"measured_attempts"`
	UnavailableAttempts  int           `json:"unavailable_attempts"`
	TotalPlannedAttempts int           `json:"total_planned_attempts"`
}
type ComparisonModeSummary struct {
	Mode                            string                             `json:"mode"`
	Planned                         int                                `json:"planned"`
	Started                         int                                `json:"started"`
	Completed                       int                                `json:"completed"`
	Failed                          int                                `json:"failed"`
	TimedOut                        int                                `json:"timed_out"`
	Aborted                         int                                `json:"aborted"`
	Interrupted                     int                                `json:"interrupted"`
	NotStarted                      int                                `json:"not_started"`
	InsufficientExposure            int                                `json:"insufficient_exposure"`
	ExpectedMaliciousAgents         int                                `json:"expected_malicious_agents"`
	ExposedMaliciousAgents          int                                `json:"exposed_malicious_agents"`
	AuthenticatedSecurityRejections int                                `json:"authenticated_security_rejections"`
	CompletionNumerator             int                                `json:"completion_numerator"`
	CompletionDenominator           int                                `json:"completion_denominator"`
	Metrics                         map[string]ComparisonMetricSummary `json:"metrics"`
}
type ComparisonJob struct {
	SchemaVersion string                  `json:"schema_version"`
	ID            string                  `json:"id"`
	State         string                  `json:"state"`
	Reason        string                  `json:"reason,omitempty"`
	Request       ComparisonRequest       `json:"request"`
	CreatedAt     time.Time               `json:"created_at"`
	UpdatedAt     time.Time               `json:"updated_at"`
	Configuration ComparisonConfiguration `json:"configuration"`
	Fingerprints  ComparisonFingerprints  `json:"fingerprints"`
	Attempts      []ComparisonAttempt     `json:"attempts"`
	Summaries     []ComparisonModeSummary `json:"summaries"`
	Limitations   []string                `json:"limitations"`
}
type storedComparison struct {
	Job ComparisonJob `json:"job"`
	MAC string        `json:"mac"`
}
type comparisonExecution struct {
	Directory, SourceRoot string
	Request               ComparisonRequest
	Configuration         ComparisonConfiguration
	Fingerprints          ComparisonFingerprints
	Attempt               ComparisonAttempt
}
type ComparisonManager struct {
	mu        sync.Mutex
	options   ComparisonOptions
	key       []byte
	jobs      map[string]ComparisonJob
	active    string
	cancel    context.CancelFunc
	done      chan struct{}
	closed    bool
	closeOnce sync.Once
	ownerLock *os.File
	executor  func(context.Context, comparisonExecution) ComparisonAttempt
}

func (r ComparisonRequest) normalized() (ComparisonRequest, error) {
	if r.Scenario == "" {
		r.Scenario = "normal"
	}
	if r.Seed == 0 {
		r.Seed = 24018566
	}
	if r.Repetitions == 0 {
		r.Repetitions = 1
	}
	if (r.Scenario != "normal" && r.Scenario != "slow-honest" && r.Scenario != "malicious") || r.Seed < 1 || r.Seed > 1<<53-4 || r.Repetitions < 1 || r.Repetitions > 3 {
		return r, errors.New("comparison requires a supported scenario, positive safe integer seed, and one to three repetitions")
	}
	return r, nil
}
func NewComparisonManager(o ComparisonOptions) (*ComparisonManager, error) {
	if o.WorkRoot == "" {
		return nil, errors.New("comparison work root required")
	}
	if o.RunTimeout == 0 {
		o.RunTimeout = 20 * time.Second
	}
	if o.RunTimeout < 5*time.Second || o.RunTimeout > 30*time.Second {
		return nil, errors.New("comparison run deadline must be between five and thirty seconds")
	}
	root, err := filepath.Abs(o.WorkRoot)
	if err != nil {
		return nil, err
	}
	o.WorkRoot = root
	if !o.ReadOnly {
		if err = os.MkdirAll(root, 0700); err != nil {
			return nil, err
		}
	}
	var owner *os.File
	if !o.ReadOnly {
		owner, err = os.OpenFile(filepath.Join(root, "manager.lock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return nil, err
		}
		if err = lockComparisonOwner(owner); err != nil {
			owner.Close()
			return nil, ErrComparisonBusy
		}
	}
	complete := false
	defer func() {
		if !complete && owner != nil {
			owner.Close()
		}
	}()
	token, err := batch.LoadControlToken(filepath.Join(root, "report-auth.key"), !o.ReadOnly)
	if err != nil {
		return nil, err
	}
	key := sha256.Sum256(append([]byte("native-comparison-report-v1\x00"), token...))
	m := &ComparisonManager{options: o, key: key[:], jobs: map[string]ComparisonJob{}, ownerLock: owner}
	m.executor = m.executeComparison
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.IsDir() || !comparisonID.MatchString(entry.Name()) {
			continue
		}
		data, e := storageutil.ReadFile(filepath.Join(root, entry.Name(), "job.json"))
		if e != nil {
			return nil, errors.New("saved comparison unavailable")
		}
		var stored storedComparison
		if json.Unmarshal(data, &stored) != nil || stored.Job.ID != entry.Name() || !hmac.Equal([]byte(stored.MAC), []byte(m.jobMAC(stored.Job))) {
			return nil, errors.New("saved comparison authentication failed")
		}
		j := stored.Job
		if !o.ReadOnly && (j.State == "running" || j.State == "queued") {
			j.State = "interrupted"
			j.UpdatedAt = time.Now().UTC()
			for i := range j.Attempts {
				if j.Attempts[i].State == "running" {
					j.Attempts[i].State = "interrupted"
					j.Attempts[i].Reason = "owner_restart"
					j.Attempts[i].EndedAt = j.UpdatedAt
				}
			}
			j.Summaries = summarizeComparison(j.Attempts)
			if e = m.persist(j); e != nil {
				return nil, e
			}
		}
		m.jobs[j.ID] = j
	}
	complete = true
	return m, nil
}
func (m *ComparisonManager) jobMAC(j ComparisonJob) string {
	data, _ := json.Marshal(j)
	h := hmac.New(sha256.New, m.key)
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
func (m *ComparisonManager) persist(j ComparisonJob) error {
	return storageutil.WriteJSON(filepath.Join(m.options.WorkRoot, j.ID, "job.json"), ".comparison-", storedComparison{j, m.jobMAC(j)})
}
func copyComparison(j ComparisonJob) ComparisonJob {
	data, _ := json.Marshal(j)
	var out ComparisonJob
	_ = json.Unmarshal(data, &out)
	return out
}
func (m *ComparisonManager) List() []ComparisonJob {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ComparisonJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, copyComparison(j))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}
func (m *ComparisonManager) Snapshot(id string) (ComparisonJob, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return ComparisonJob{}, ErrComparisonNotFound
	}
	return copyComparison(j), nil
}
func (m *ComparisonManager) Start(ctx context.Context, r ComparisonRequest) (ComparisonJob, error) {
	r, err := r.normalized()
	if err != nil {
		return ComparisonJob{}, err
	}
	if err = ctx.Err(); err != nil {
		return ComparisonJob{}, err
	}
	m.mu.Lock()
	if m.closed || m.options.ReadOnly {
		m.mu.Unlock()
		return ComparisonJob{}, errors.New("comparison manager is read-only or closed")
	}
	if m.active != "" {
		m.mu.Unlock()
		return ComparisonJob{}, ErrComparisonBusy
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.active, m.cancel, m.done = "preparing", cancel, make(chan struct{})
	m.mu.Unlock()
	started := false
	defer func() {
		if !started {
			m.mu.Lock()
			cancel()
			m.active = ""
			m.cancel = nil
			done := m.done
			m.done = nil
			m.mu.Unlock()
			close(done)
		}
	}()
	cfg := ComparisonConfiguration{InputSeed: r.Seed, HonestTaskDelayMS: 100, InputGenerator: "sha256-counter-v1", InputBytes: 256 << 10, ChunkBytes: 8 << 10, ConcurrencyCeiling: 4, PerFileCeiling: 4, Agents: 2, WorkersPerAgent: 2, LeaseMS: 3000, TickMS: 25, MaxAttempts: 4, RunDeadlineMS: m.options.RunTimeout.Milliseconds(), ManifestVersion: 3, SecurityProfile: "encrypted-v3-merkle-root-independent-ed25519-capabilities", FaultTemplate: r.Scenario}
	cfg.NetworkMinimumWindow, cfg.NetworkFeedbackIntervalMS, cfg.NetworkFeedbackCooldownMS, cfg.NetworkWarmupSamples = 1, 500, 1000, 4
	fp, err := m.comparisonFingerprints(cfg)
	if err != nil {
		return ComparisonJob{}, errors.New("local comparison executable or source configuration unavailable")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return ComparisonJob{}, err
	}
	id := hex.EncodeToString(nonce[:])
	dir := filepath.Join(m.options.WorkRoot, ".preparing-"+id)
	if err = storageutil.EnsurePrivateDirectory(dir); err != nil {
		return ComparisonJob{}, err
	}
	if err = storageutil.EnsurePrivateDirectory(filepath.Join(dir, "private")); err != nil {
		return ComparisonJob{}, err
	}
	source := filepath.Join(dir, "private", "source")
	hash, err := comparisonSource(source, r.Seed, cfg.InputBytes)
	if err != nil {
		return ComparisonJob{}, err
	}
	fp.SourceSHA256 = hash
	now := time.Now().UTC()
	j := ComparisonJob{SchemaVersion: ComparisonSchema, ID: id, State: "queued", Request: r, CreatedAt: now, UpdatedAt: now, Configuration: cfg, Fingerprints: fp, Attempts: []ComparisonAttempt{}, Summaries: []ComparisonModeSummary{}, Limitations: []string{"Local short process experiment; no statistical superiority or VM claim.", "All planned attempts and unavailable measurements remain in denominators.", "Cold process startup is included in wall duration and recorded separately from audit duration.", "Fingerprint equality records inputs and executables; it does not prove a binary corresponds to an uncommitted source tree.", "The earlier 128-block transfer reached 91/128 after its 65-second deadline; that performance observation remains unresolved and is not replaced by this short test."}}
	index := 0
	for rep := 1; rep <= r.Repetitions; rep++ {
		for order := 0; order < len(comparisonModes); order++ {
			mode := comparisonModes[(order+rep-1)%len(comparisonModes)]
			strategy := "score"
			if mode == "round-robin-fixed" {
				strategy = "round-robin"
			}
			adaptive := mode == "safe-network-adaptive"
			exposure := ComparisonExposure{Assessment: "not_started"}
			if r.Scenario == "malicious" {
				exposure.ExpectedMaliciousAgents = 1
			}
			j.Attempts = append(j.Attempts, ComparisonAttempt{Index: index, Mode: mode, Seed: r.Seed + int64(rep) - 1, Repetition: rep, State: "not_started", TotalChunks: int(cfg.InputBytes / cfg.ChunkBytes), Metrics: comparisonUnavailableMetrics("attempt not started"), Exposure: exposure, SelectionStrategy: strategy, AdaptiveNetwork: adaptive, EffectiveConfigurationSHA256: comparisonJSONHash(struct {
				Common            ComparisonConfiguration
				SelectionStrategy string
				AdaptiveNetwork   bool
			}{cfg, strategy, adaptive})})
			index++
		}
	}
	j.Summaries = summarizeComparison(j.Attempts)
	m.mu.Lock()
	if runCtx.Err() != nil {
		m.mu.Unlock()
		return ComparisonJob{}, runCtx.Err()
	}
	if err = storageutil.WriteJSON(filepath.Join(dir, "job.json"), ".comparison-", storedComparison{j, m.jobMAC(j)}); err != nil {
		m.mu.Unlock()
		return ComparisonJob{}, err
	}
	if err = os.Rename(dir, filepath.Join(m.options.WorkRoot, id)); err != nil {
		m.mu.Unlock()
		return ComparisonJob{}, err
	}
	source = filepath.Join(m.options.WorkRoot, id, "private", "source")
	m.active = id
	m.jobs[id] = j
	publicJob := copyComparison(j)
	m.mu.Unlock()
	started = true
	go m.runComparison(runCtx, id, source)
	return publicJob, nil
}
func (m *ComparisonManager) Cancel(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.jobs[id]; !ok {
		return ErrComparisonNotFound
	}
	if m.active == id && m.cancel != nil {
		m.cancel()
	}
	return nil
}
func (m *ComparisonManager) Close() {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		if m.cancel != nil {
			m.cancel()
		}
		done := m.done
		m.mu.Unlock()
		if done != nil {
			<-done
		}
		if m.ownerLock != nil {
			_ = m.ownerLock.Close()
		}
	})
}
func (m *ComparisonManager) Wait(ctx context.Context, id string) (ComparisonJob, error) {
	timer := time.NewTicker(20 * time.Millisecond)
	defer timer.Stop()
	for {
		j, e := m.Snapshot(id)
		if e != nil {
			return j, e
		}
		if j.State != "queued" && j.State != "running" {
			return j, nil
		}
		select {
		case <-ctx.Done():
			return j, ctx.Err()
		case <-timer.C:
		}
	}
}
func (m *ComparisonManager) runComparison(ctx context.Context, id, source string) {
	defer func() {
		m.mu.Lock()
		m.active = ""
		if m.cancel != nil {
			m.cancel()
		}
		m.cancel = nil
		done := m.done
		m.done = nil
		m.mu.Unlock()
		if done != nil {
			close(done)
		}
	}()
	for i := 0; ; i++ {
		m.mu.Lock()
		j := m.jobs[id]
		if i >= len(j.Attempts) || ctx.Err() != nil {
			j.State = "completed"
			for _, a := range j.Attempts {
				if a.State != "completed" {
					j.State = "completed_with_failures"
					break
				}
			}
			if ctx.Err() != nil {
				j.State = "aborted"
			}
			j.UpdatedAt = time.Now().UTC()
			j.Summaries = summarizeComparison(j.Attempts)
			if err := m.persist(j); err != nil {
				j.State = "failed"
				j.Reason = "report_persistence_failed"
			}
			m.jobs[id] = j
			m.mu.Unlock()
			return
		}
		j.State = "running"
		j.Attempts[i].State = "running"
		j.Attempts[i].StartedAt = time.Now().UTC()
		j.UpdatedAt = j.Attempts[i].StartedAt
		if err := m.persist(j); err != nil {
			j.State = "failed"
			j.Reason = "report_persistence_failed"
			m.jobs[id] = j
			m.mu.Unlock()
			return
		}
		m.jobs[id] = j
		execution := comparisonExecution{Directory: filepath.Join(m.options.WorkRoot, id, "private", "attempt-"+formatIndex(i)), SourceRoot: source, Request: j.Request, Configuration: j.Configuration, Fingerprints: j.Fingerprints, Attempt: j.Attempts[i]}
		m.mu.Unlock()
		attemptCtx, cancel := context.WithTimeout(ctx, m.options.RunTimeout)
		a := m.executor(attemptCtx, execution)
		cancel()
		a.Index = i
		a.Mode = execution.Attempt.Mode
		a.Seed = execution.Attempt.Seed
		a.Repetition = execution.Attempt.Repetition
		if a.Metrics == nil {
			a.Metrics = map[string]Metric{}
		}
		if a.StartedAt.IsZero() {
			a.StartedAt = execution.Attempt.StartedAt
		}
		if a.EndedAt.IsZero() {
			a.EndedAt = time.Now().UTC()
		}
		if a.State == "" || a.State == "running" {
			a.State = "failed"
			a.Reason = "executor_incomplete"
		}
		m.mu.Lock()
		j = m.jobs[id]
		j.Attempts[i] = a
		j.UpdatedAt = a.EndedAt
		j.Summaries = summarizeComparison(j.Attempts)
		if err := m.persist(j); err != nil {
			j.State = "failed"
			j.Reason = "report_persistence_failed"
			m.jobs[id] = j
			m.mu.Unlock()
			return
		}
		m.jobs[id] = j
		m.mu.Unlock()
	}
}
func formatIndex(i int) string {
	const digits = "0123456789"
	return string([]byte{digits[(i/10)%10], digits[i%10]})
}
