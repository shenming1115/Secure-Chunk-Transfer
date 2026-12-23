package main

import (
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/receiver"
)

// S2 opt-in mechanisms. Both are off by default, and with their zero values the
// Coordinator behaves exactly as at 91402b2.

const (
	receiverLifecycleFinalizing = "finalizing"
	// The poll interval starts at 50 ms and doubles up to 1 s (review B4), so
	// a status that turns verified soon after the first answer costs tens of
	// milliseconds, not a fixed second.
	finalConfirmPollInitial = 50 * time.Millisecond
	finalConfirmPollMax     = time.Second

	// Same bound as the multi-receiver fix (1247469): Receiver finalization
	// reads the whole file three times (staging hash and the double-read
	// post-publication snapshot), assumed at least finalConfirmMinBytesPerSecond
	// per read, on top of a fixed allowance.
	finalConfirmBaseTimeout       = time.Minute
	finalConfirmHashReads         = 3
	finalConfirmMinBytesPerSecond = 20 << 20
	// A Receiver whose status requests keep failing this long fails the session,
	// matching the multi-receiver -receiver-unreachable-timeout default.
	finalConfirmUnreachableTimeout = 30 * time.Second
)

// checkpointThrottle limits how often the per-event checkpoint is written. At
// 4096 chunks each save serializes the whole State (about 2-4 MB) twice and
// fsyncs it; one save per event left results queued past their lease. Skipping
// a save only changes how far a crashed Coordinator can resume from; it never
// feeds back into scheduling. Terminal saves bypass the throttle.
type checkpointThrottle struct {
	interval time.Duration
	last     time.Time
}

func (t *checkpointThrottle) allow(now time.Time) bool {
	if t.interval <= 0 {
		return true
	}
	if !t.last.IsZero() && now.Sub(t.last) < t.interval {
		return false
	}
	t.last = now
	return true
}

// checkpointer writes per-event checkpoints through the throttle. The terminal
// saves before and after final verification call save directly.
type checkpointer struct {
	gate checkpointThrottle
	save func()
}

func (c *checkpointer) persist(now time.Time) {
	if c.gate.allow(now) {
		c.save()
	}
}

// finalConfirmBudget returns how long the Coordinator may wait for a confirmed
// final status of a file of totalBytes.
func finalConfirmBudget(totalBytes int64) time.Duration {
	hashing := time.Duration(float64(totalBytes) * finalConfirmHashReads / finalConfirmMinBytesPerSecond * float64(time.Second))
	return finalConfirmBaseTimeout + hashing
}

type finalConfirmPolicy struct {
	// enabled false reads the status once, as the formal Coordinator does.
	enabled     bool
	budget      time.Duration
	unreachable time.Duration
}

// awaitFinalStatus reads the Receiver's final status. When enabled, a failed
// request or a signed "finalizing" status is retried until the budget runs out,
// or until requests have failed continuously for the unreachable timeout. The
// last answer is then returned and finalStatusVerified rejects it, so the
// session fails closed. A session with failed chunks cannot verify and never
// waits.
func awaitFinalStatus(fetch func() (receiver.SessionStatus, error), secret []byte, policy finalConfirmPolicy, failed int, sleep func(time.Duration), now func() time.Time) (receiver.SessionStatus, error) {
	status, err := fetch()
	if !policy.enabled || failed > 0 {
		return status, err
	}
	start := now()
	var failingSince time.Time
	interval := finalConfirmPollInitial
	for {
		if err == nil {
			failingSince = time.Time{}
		} else if failingSince.IsZero() {
			failingSince = now()
		}
		if !finalConfirmPending(status, err, secret) || now().Sub(start) >= policy.budget {
			return status, err
		}
		if err != nil && now().Sub(failingSince) >= policy.unreachable {
			return status, err
		}
		sleep(interval)
		interval = min(2*interval, finalConfirmPollMax)
		status, err = fetch()
	}
}

func finalConfirmPending(status receiver.SessionStatus, err error, secret []byte) bool {
	if err != nil {
		return true
	}
	return status.Lifecycle == receiverLifecycleFinalizing && transfercrypto.VerifyStatusSignature(secret, status.AuthFields(), status.Signature)
}

// finalStatusVerified is the formal Coordinator's final-verification rule,
// unchanged: a signed status for this manifest that reports the expected hash
// as verified.
func finalStatusVerified(status receiver.SessionStatus, err error, secret []byte, manifestDigest, finalFileHash string) bool {
	signatureValid := err == nil && transfercrypto.VerifyStatusSignature(secret, status.AuthFields(), status.Signature)
	return signatureValid && status.ManifestDigest == manifestDigest && status.FinalFileVerified && status.ActualFinalFileHash == finalFileHash
}
