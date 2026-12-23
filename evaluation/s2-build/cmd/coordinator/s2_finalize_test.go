package main

import (
	"errors"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/receiver"
)

func TestCheckpointThrottleZeroIntervalAllowsEverySave(t *testing.T) {
	gate := checkpointThrottle{}
	now := time.Unix(1000, 0)
	for i := 0; i < 5; i++ {
		if !gate.allow(now) {
			t.Fatalf("save %d skipped with the throttle off", i)
		}
	}
}

func TestCheckpointThrottleLimitsSaves(t *testing.T) {
	gate := checkpointThrottle{interval: time.Second}
	start := time.Unix(1000, 0)
	got := []bool{
		gate.allow(start),
		gate.allow(start.Add(300 * time.Millisecond)),
		gate.allow(start.Add(999 * time.Millisecond)),
		gate.allow(start.Add(time.Second)),
		gate.allow(start.Add(1500 * time.Millisecond)),
	}
	want := []bool{true, false, false, true, false}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("allow #%d = %t, want %t (all %v)", i, got[i], want[i], got)
		}
	}
}

func TestFinalConfirmBudgetMatchesMultiReceiverFormula(t *testing.T) {
	// 1 min + 3 reads of the file at 20 MiB/s.
	if got, want := finalConfirmBudget(64<<20), time.Minute+9600*time.Millisecond; got != want {
		t.Fatalf("64 MiB budget = %s, want %s", got, want)
	}
	if got, want := finalConfirmBudget(1<<30), time.Minute+153600*time.Millisecond; got != want {
		t.Fatalf("1 GiB budget = %s, want %s", got, want)
	}
}

type fakeClock struct{ now time.Time }

func (c *fakeClock) sleep(d time.Duration) { c.now = c.now.Add(d) }
func (c *fakeClock) time() time.Time       { return c.now }

const (
	testDigest = "digest"
	testHash   = "hash"
)

var finalSecret = []byte("secret")

func statusWith(lifecycle string, verified bool) receiver.SessionStatus {
	status := receiver.SessionStatus{SessionID: "s", Lifecycle: lifecycle, ManifestDigest: testDigest}
	if verified {
		status.FinalFileVerified, status.ActualFinalFileHash = true, testHash
	}
	return status
}

func signed(status receiver.SessionStatus, secret []byte) receiver.SessionStatus {
	status.Signature = transfercrypto.SignStatus(secret, status.AuthFields())
	return status
}

type answer struct {
	status receiver.SessionStatus
	err    error
}

var (
	finalizing      = answer{status: signed(statusWith("finalizing", false), finalSecret)}
	verified        = answer{status: signed(statusWith("completed", true), finalSecret)}
	unreachable     = answer{err: errors.New("context deadline exceeded")}
	forgedFinal     = answer{status: signed(statusWith("finalizing", false), []byte("attacker"))}
	forgedVerified  = answer{status: signed(statusWith("completed", true), []byte("attacker"))}
	unsignedVerdict = answer{status: statusWith("completed", true)}
)

// script answers in order and repeats its last answer; it records when each
// request was made on the fake clock.
type script struct {
	clock   *fakeClock
	answers []answer
	calls   []time.Duration
	start   time.Time
}

func (s *script) fetch() (receiver.SessionStatus, error) {
	i := len(s.calls)
	if i >= len(s.answers) {
		i = len(s.answers) - 1
	}
	s.calls = append(s.calls, s.clock.now.Sub(s.start))
	return s.answers[i].status, s.answers[i].err
}

type poll struct {
	calls int
	at    time.Duration
}

// firstPollAtOrAfter is the poll schedule of awaitFinalStatus: the number of
// requests made and the time of the last one when it stops at limit.
func firstPollAtOrAfter(limit time.Duration) poll {
	at, interval, calls := time.Duration(0), finalConfirmPollInitial, 1
	for at < limit {
		at += interval
		interval = min(2*interval, finalConfirmPollMax)
		calls++
	}
	return poll{calls, at}
}

func TestFinalConfirmPollBacksOff(t *testing.T) {
	if p := firstPollAtOrAfter(2 * time.Second); p.calls != 7 || p.at != 2550*time.Millisecond {
		t.Fatalf("schedule = %+v, want 7 polls, last at 2.55 s", p)
	}
	if got := finalConfirmBudget(64 << 20); got != 60*time.Second+9600*time.Millisecond {
		t.Fatalf("64 MiB confirmation bound = %s, want 69.6 s (above the 60 s centre budget, which binds first)", got)
	}
}

func TestAwaitFinalStatusFailsClosed(t *testing.T) {
	enabled := finalConfirmPolicy{enabled: true, budget: finalConfirmBudget(1 << 30), unreachable: finalConfirmUnreachableTimeout}
	cases := []struct {
		name     string
		answers  []answer
		policy   finalConfirmPolicy
		failed   int
		calls    int
		lastAt   time.Duration
		verified bool
	}{
		{name: "off reads once like the formal coordinator", answers: []answer{finalizing, verified}, calls: 1},
		{name: "off keeps a failed request", answers: []answer{unreachable, verified}, calls: 1},
		// Polls at 0, 50, 150, 350, 750 ms, 1.55 s, then every second (review B4).
		{name: "signed finalizing is awaited until verified", answers: []answer{finalizing, finalizing, verified}, policy: enabled, calls: 3, lastAt: 150 * time.Millisecond, verified: true},
		{name: "a transient request failure is retried", answers: []answer{unreachable, verified}, policy: enabled, calls: 2, lastAt: 50 * time.Millisecond, verified: true},
		{name: "unreachable receiver fails at the unreachable timeout", answers: []answer{unreachable}, policy: enabled, calls: firstPollAtOrAfter(30 * time.Second).calls, lastAt: firstPollAtOrAfter(30 * time.Second).at},
		{name: "unreachable timer restarts after a reply", answers: []answer{unreachable, finalizing, unreachable}, policy: enabled, calls: firstPollAtOrAfter(150*time.Millisecond + 30*time.Second).calls, lastAt: firstPollAtOrAfter(150*time.Millisecond + 30*time.Second).at},
		{name: "finalizing that never ends fails at the budget", answers: []answer{finalizing}, policy: enabled, calls: firstPollAtOrAfter(finalConfirmBudget(1 << 30)).calls, lastAt: firstPollAtOrAfter(finalConfirmBudget(1 << 30)).at},
		{name: "forged finalizing is not awaited", answers: []answer{forgedFinal, verified}, policy: enabled, calls: 1},
		{name: "forged verified status is rejected", answers: []answer{forgedVerified, verified}, policy: enabled, calls: 1},
		{name: "unsigned verified status is rejected", answers: []answer{unsignedVerdict, verified}, policy: enabled, calls: 1},
		{name: "failed chunks never wait", answers: []answer{finalizing, verified}, policy: enabled, failed: 1, calls: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{now: time.Unix(1000, 0)}
			s := &script{clock: clock, answers: tc.answers, start: clock.now}
			status, err := awaitFinalStatus(s.fetch, finalSecret, tc.policy, tc.failed, clock.sleep, clock.time)
			got := finalStatusVerified(status, err, finalSecret, testDigest, testHash)
			if len(s.calls) != tc.calls || s.calls[len(s.calls)-1] != tc.lastAt || got != tc.verified {
				t.Fatalf("calls=%d last=%s verified=%t, want calls=%d last=%s verified=%t", len(s.calls), s.calls[len(s.calls)-1], got, tc.calls, tc.lastAt, tc.verified)
			}
		})
	}
}

func TestFinalStatusVerifiedRule(t *testing.T) {
	good := signed(statusWith("completed", true), finalSecret)
	wrongDigest := statusWith("completed", true)
	wrongDigest.ManifestDigest = "other"
	wrongHash := statusWith("completed", true)
	wrongHash.ActualFinalFileHash = "other"
	cases := []struct {
		name   string
		status receiver.SessionStatus
		err    error
		want   bool
	}{
		{"signed verified status", good, nil, true},
		{"request error", good, errors.New("x"), false},
		{"finalizing", signed(statusWith("finalizing", false), finalSecret), nil, false},
		{"wrong manifest digest", signed(wrongDigest, finalSecret), nil, false},
		{"wrong final hash", signed(wrongHash, finalSecret), nil, false},
		{"forged signature", signed(statusWith("completed", true), []byte("attacker")), nil, false},
	}
	for _, tc := range cases {
		if got := finalStatusVerified(tc.status, tc.err, finalSecret, testDigest, testHash); got != tc.want {
			t.Errorf("%s: verified=%t, want %t", tc.name, got, tc.want)
		}
	}
}
