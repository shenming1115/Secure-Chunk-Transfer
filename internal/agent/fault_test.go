package agent

import (
	"bytes"
	"testing"
	"time"
)

func TestTamperHelperModifiesBytes(t *testing.T) {
	original := []byte{1, 2, 3}
	tampered := TamperBytes(original)

	if bytes.Equal(original, tampered) {
		t.Fatal("expected tampered bytes to differ")
	}
	if !bytes.Equal(original, []byte{1, 2, 3}) {
		t.Fatal("tamper helper modified input slice")
	}
}

func TestDropDecisionRespectsProbabilityBoundaries(t *testing.T) {
	never := NewFaultInjector(FaultConfig{DropRate: 0}, 1)
	if never.ShouldDrop() {
		t.Fatal("drop-rate 0 should never drop")
	}

	always := NewFaultInjector(FaultConfig{DropRate: 1}, 1)
	if !always.ShouldDrop() {
		t.Fatal("drop-rate 1 should always drop")
	}
}

func TestDropFirstGuaranteesDeterministicTimeoutEvidence(t *testing.T) {
	injector := NewFaultInjector(FaultConfig{DropFirst: 2, DropRate: 0}, 42)
	got := []bool{injector.ShouldDrop(), injector.ShouldDrop(), injector.ShouldDrop(), injector.ShouldDrop()}
	want := []bool{true, true, false, false}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("decision %d=%t, want %t", i, got[i], want[i])
		}
	}
}

func TestForgeCompletedDecisionRespectsProbabilityBoundaries(t *testing.T) {
	never := NewFaultInjector(FaultConfig{ForgeCompletedRate: 0}, 1)
	if never.ShouldForgeCompleted() {
		t.Fatal("forge-completed-rate 0 should never forge")
	}

	always := NewFaultInjector(FaultConfig{ForgeCompletedRate: 1}, 1)
	if !always.ShouldForgeCompleted() {
		t.Fatal("forge-completed-rate 1 should always forge")
	}
}

func TestOnOffFaultPatternIsDeterministic(t *testing.T) {
	injector := NewFaultInjector(FaultConfig{OnOffPeriod: 4, OnOffMalicious: 2}, 42)
	want := []bool{true, true, false, false, true, true, false, false}
	for index, expected := range want {
		if got := injector.ShouldTamper(); got != expected {
			t.Fatalf("decision %d=%t, want %t", index, got, expected)
		}
	}
}

func TestBoundedFaultWindowOnsetAndRecovery(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	injector := NewFaultInjector(FaultConfig{Window: &FaultWindow{StartAt: start, Duration: 3 * time.Second, DropRate: 1}}, 42)
	now := start.Add(-time.Nanosecond)
	injector.now = func() time.Time { return now }
	if injector.ShouldDrop() {
		t.Fatal("fault activated before onset")
	}
	now = start
	if !injector.ShouldDrop() || injector.ShouldTamper() {
		t.Fatal("declared transport fault did not remain transport-only")
	}
	now = start.Add(3 * time.Second)
	if injector.ShouldDrop() || injector.ShouldTamper() {
		t.Fatal("honest Agent did not recover at the end of the window")
	}
}
