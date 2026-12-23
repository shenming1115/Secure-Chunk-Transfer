package batch

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestControlCommandUsesPostWaitTimeForFreshness(t *testing.T) {
	s, owner, _, now := controlFixture(t)
	// The command sampled now before waiting. While it waited, the runner
	// published a heartbeat two seconds newer than that request timestamp.
	v, err := s.Pulse(owner, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if v.Connected(now) {
		t.Fatal("fixture did not reproduce a future heartbeat relative to old request time")
	}
	var samples atomic.Int32
	s.clock = func() time.Time {
		if samples.Add(1) == 1 {
			return now
		}
		return now.Add(2 * time.Second)
	}
	v, err = s.Command("", "pause", v.Generation, now)
	if err != nil || v.Batch.Phase != "paused" {
		t.Fatalf("fresh runner rejected after lock/read wait: %+v %v", v.Batch, err)
	}
}

func TestControlCommandStillRejectsFutureHeartbeat(t *testing.T) {
	s, owner, _, now := controlFixture(t)
	v, err := s.Pulse(owner, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	s.clock = func() time.Time { return now }
	if _, err = s.Command("", "pause", v.Generation, now); !errors.Is(err, ErrControlOffline) {
		t.Fatalf("future heartbeat bypassed one-second bound: %v", err)
	}
}

func TestControlCommandStillRejectsOfflineRunnerAfterWait(t *testing.T) {
	s, owner, _, now := controlFixture(t)
	var samples atomic.Int32
	s.clock = func() time.Time {
		if samples.Add(1) == 1 {
			return now
		}
		return now.Add(ControlFreshness + 2*time.Second)
	}
	v, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Command("", "pause", v.Generation, now); !errors.Is(err, ErrControlOffline) {
		t.Fatalf("stale runner became fresh merely because a command waited: %v", err)
	}
	s.clock = nil
	if err = s.Detach(owner); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Command("", "pause", v.Generation, time.Now().UTC()); !errors.Is(err, ErrControlOffline) {
		t.Fatalf("detached runner accepted command: %v", err)
	}
}

func TestControlOldLoopTimesCannotRegressHeartbeat(t *testing.T) {
	s, owner, task, now := controlFixture(t)
	v, err := s.Pulse(owner, now.Add(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	latest := v.Heartbeat
	id, ok, err := s.ReserveTask(owner, task, controlAssignment(t, s, task, 0, 1), now)
	if err != nil || !ok {
		t.Fatalf("intent: %v %v", ok, err)
	}
	if err = s.Release(owner, id, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	v, err = s.Pulse(owner, now.Add(-2*time.Second))
	if err != nil || v.Heartbeat.Before(latest) {
		t.Fatalf("stale dispatch/release/pulse time regressed heartbeat: before=%s after=%s error=%v", latest, v.Heartbeat, err)
	}
}
