package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func TestTrustObservationsDefaultOffByteIdentical(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	r, err := transfermetrics.NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	state := scheduler.NewStateWithOptions(2, 3, time.Second)
	state.Agents["a1"] = &scheduler.AgentStats{SecurityTrust: 0.9, OperationalReliability: 0.8, AgentState: scheduler.AgentState("healthy")}
	o := multiReceiverOptions{recorder: r, m: &manifest.Manifest{SessionID: "session"}}
	if err := r.Emit(transfermetrics.Event{Timestamp: time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC), Type: "existing_event", SessionID: "session"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	emitTrustObservations(o, state)
	lane := &receiverLane{Status: laneStatusActive}
	lane.unreachableSince.Store(time.Now().UnixNano())
	emitLaneObservation(o, lane, false, func(*receiverLane, transfermetrics.Event) { t.Fatal("disabled observation emitted") })
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("zero interval changed event bytes")
	}
}

func TestTrustObservationsCopyExistingValuesWithoutMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	r, err := transfermetrics.NewRecorder(path)
	if err != nil {
		t.Fatal(err)
	}
	state := scheduler.NewStateWithOptions(2, 3, time.Second)
	state.Agents["a4"] = &scheduler.AgentStats{SecurityTrust: 0.12, OperationalReliability: 0.83, PerformanceScore: 0.4, AgentState: scheduler.AgentState("quarantined")}
	before, _ := json.Marshal(state)
	o := multiReceiverOptions{recorder: r, m: &manifest.Manifest{SessionID: "session"}, trustSnapshotInterval: time.Second}
	emitTrustObservations(o, state)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(state)
	if !bytes.Equal(before, after) {
		t.Fatal("observation mutated scheduler")
	}
	events := readEvents(t, path)
	if len(events) != 1 || events[0].Type != "agent_trust_snapshot" || events[0].Metrics["security_trust"] != 0.12 || events[0].Metrics["operational_reliability"] != 0.83 {
		t.Fatal(events)
	}
	var got []string
	emit := func(_ *receiverLane, e transfermetrics.Event) { got = append(got, e.Type) }
	lane := &receiverLane{Status: laneStatusActive}
	lane.unreachableSince.Store(time.Now().UnixNano())
	emitLaneObservation(o, lane, false, emit)
	lane.unreachableSince.Store(0)
	emitLaneObservation(o, lane, true, emit)
	if !reflect.DeepEqual(got, []string{"receiver_lane_paused", "receiver_lane_resumed"}) {
		t.Fatal(got)
	}
}
