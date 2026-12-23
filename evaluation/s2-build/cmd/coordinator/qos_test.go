package main

import (
	"github.com/capstone/secure-transfer/internal/scheduler"
	"testing"
)

func TestExplicitConcurrencyFlagOverridesConfigAndZeroIsUnlimited(t *testing.T) {
	cfg := scheduler.DefaultConfig()
	cfg.MaxInFlightPerAgent = 3
	if err := applyAgentConcurrencyOverride(&cfg, 0, false); err != nil || cfg.MaxInFlightPerAgent != 3 {
		t.Fatal("omitted flag changed configured Agent concurrency")
	}
	if err := applyAgentConcurrencyOverride(&cfg, 4, true); err != nil || cfg.MaxInFlightPerAgent != 4 {
		t.Fatal("explicit flag did not override config")
	}
	if err := applyAgentConcurrencyOverride(&cfg, 0, true); err != nil || cfg.MaxInFlightPerAgent < 1<<20 {
		t.Fatal("explicit zero is not unlimited")
	}
	if err := applyAgentConcurrencyOverride(&cfg, -1, true); err == nil {
		t.Fatal("negative concurrency accepted")
	}
}

func TestActiveLeaseCountIncludesEveryAgent(t *testing.T) {
	s := scheduler.NewState(3)
	s.Chunks[0].State = scheduler.StateInProgress
	s.Chunks[0].AssignedAgent = "a"
	s.Chunks[1].State = scheduler.StateInProgress
	s.Chunks[1].AssignedAgent = "b"
	if got := activeChunkLeases(s); got != 2 {
		t.Fatalf("active leases=%d", got)
	}
}

func TestCheckpointChunkSetRejectsMissingSparseAndWrongRecords(t *testing.T) {
	if err := validateCheckpointChunkSet(scheduler.NewState(2), 2); err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*scheduler.State){
		func(s *scheduler.State) { delete(s.Chunks, 0) },
		func(s *scheduler.State) { s.Chunks[2] = s.Chunks[1]; delete(s.Chunks, 1) },
		func(s *scheduler.State) { s.Chunks[1].Index = 3 },
		func(s *scheduler.State) { s.Chunks[1] = nil },
	} {
		s := scheduler.NewState(2)
		alter(s)
		if err := validateCheckpointChunkSet(s, 2); err == nil {
			t.Fatal("incomplete/malformed checkpoint chunk set accepted")
		}
	}
}
