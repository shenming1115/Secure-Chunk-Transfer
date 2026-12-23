package transferctl

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/evaluation"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/metrics"
)

// This synthetic regression fixture mirrors the transport-failure event shape:
// failed + no Receiver reason. It is not a captured production run. Its only
// authentication value is the existing public demo fixture value, dev-secret.
func sessionEmptyReasonFixture(t *testing.T, directory string) string {
	t.Helper()
	key := []byte("dev-secret")
	start := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	events := []metrics.Event{{Timestamp: start, Type: "multi_receiver_session", SessionID: "empty-reason-regression", Metrics: map[string]any{"receivers": []string{"r1", "r2", "r3"}}}}
	appendEvent := func(kind, lane, agent, status, reason string, chunk, attempt int) {
		events = append(events, metrics.Event{Timestamp: start.Add(time.Duration(len(events)) * time.Second), Type: kind, SessionID: "empty-reason-regression", AgentID: agent, Status: status, Reason: reason, ChunkIndex: chunk, Attempt: attempt, DurationMS: 25, Metrics: map[string]any{"receiver_id": lane}})
	}
	for _, lane := range []string{"r1", "r2"} {
		for chunk := 0; chunk < 2; chunk++ {
			agent := []string{"a1", "a2", "a3", "a4"}[(chunk+map[string]int{"r1": 0, "r2": 2}[lane])%4]
			appendEvent("assignment", lane, agent, "assigned", "", chunk, 1)
			if lane == "r1" && chunk == 1 {
				appendEvent("result", lane, agent, "rejected", "", chunk, 1)
				appendEvent("assignment", lane, agent, "assigned", "", chunk, 2)
			}
			attempt := 1
			if lane == "r1" && chunk == 1 {
				attempt = 2
			}
			appendEvent("result", lane, agent, "completed", "", chunk, attempt)
		}
		appendEvent("receiver_lane_final", lane, "", "verified", "", 0, 0)
	}
	for chunk := 0; chunk < 2; chunk++ {
		appendEvent("assignment", "r3", "a1", "assigned", "", chunk, 1)
		appendEvent("result", "r3", "a1", "failed", "", chunk, 1)
	}
	appendEvent("receiver_lane_final", "r3", "", "failed", "receiver_unreachable", 0, 0)
	events = append(events, metrics.Event{Timestamp: start.Add(time.Duration(len(events)) * time.Second), Type: "multi_receiver_final", SessionID: "empty-reason-regression", Status: "partial"})
	lines := sessionEncodeEvents(t, events, key)
	// The producer's omitempty emits the first failed result without reason.
	// Explicit reason="" is the same decoded event and must authenticate too.
	for i, event := range events {
		if event.Type == "result" && event.Status == "failed" && event.ChunkIndex == 1 {
			lines[i] = bytes.Replace(lines[i], []byte(`"status":"failed"`), []byte(`"status":"failed","reason":""`), 1)
		}
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	sessionWrite(t, filepath.Join(directory, "events.jsonl"), lines)
	m := manifest.Manifest{FormatVersion: 3, KeyID: "public-fixture-key", DigestAlgorithm: "BLAKE3-256", FileID: "public-fixture", FileVersion: "1", SessionID: "empty-reason-regression", TotalFileSize: 2, ChunkSize: 1, TotalChunks: 2, FinalFileHash: strings.Repeat("a", 64), VerificationMode: manifest.VerificationMerkleRoot, StorageProfile: manifest.StorageProfileReplicated}
	m.ManifestSignature = transfercrypto.SignManifest(key, manifest.AuthFields(&m))
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string][]byte{"manifest.json": data, "transfer-secret.txt": key} {
		if err := os.WriteFile(filepath.Join(directory, name), value, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func TestSessionEmptyReasonPublicProjection(t *testing.T) {
	directory := sessionEmptyReasonFixture(t, filepath.Join(t.TempDir(), "fixture"))
	if target := os.Getenv("SESSION_EMPTY_REASON_FIXTURE_OUT"); target != "" {
		directory = sessionEmptyReasonFixture(t, target)
	}
	key := []byte("dev-secret")
	live, err := NewSessionModel(SessionOptions{EventsPath: filepath.Join(directory, "events.jsonl"), CheckpointDir: directory, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	observed := sessionSnapshot(t, live)
	if observed.Integrity.ChainStatus != "verified" || observed.Integrity.MACStatus != "verified" || observed.Verified != 2 {
		t.Fatalf("synthetic fixture failed authentication/state: %+v", observed.Integrity)
	}
	counts := map[string]int{}
	for _, bucket := range observed.Timeline {
		for code, count := range bucket.Counts {
			if strings.HasSuffix(code, ":") {
				t.Fatalf("empty-reason timeline key %q", code)
			}
			counts[code] += count
		}
	}
	if !reflect.DeepEqual(counts, map[string]int{"completed": 4, "rejected": 1, "failed": 2}) {
		t.Fatalf("bare status counts lost or invented: %+v", counts)
	}
	if observed.Agents[0].Evidence["failed"] != 2 || observed.Agents[1].Evidence["rejected"] != 1 {
		t.Fatalf("bare evidence counts lost: %+v", observed.Agents)
	}
	missing, explicit := 0, 0
	data, err := os.ReadFile(filepath.Join(directory, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		var raw map[string]any
		if json.Unmarshal(line, &raw) == nil && raw["type"] == "result" && raw["status"] == "failed" {
			if value, ok := raw["reason"]; !ok {
				missing++
			} else if value == "" {
				explicit++
			}
		}
	}
	if missing != 1 || explicit != 1 {
		t.Fatalf("fixture must cover omitted and explicit empty reasons: missing=%d empty=%d", missing, explicit)
	}
	bundle, err := ExportPublicReplay(context.Background(), SessionOptions{ReplayDir: directory, Secret: key})
	if err != nil {
		t.Fatal(err)
	}
	published, _ := verifyPublicBundle(t, bundle)
	for index, lane := range observed.Lanes {
		out := published.Lanes[index]
		if lane.ID != out.ID || lane.State != out.State || lane.Reason != out.Reason || lane.Completed != out.Completed || lane.Rejected != out.Rejected || lane.Failed != out.Failed || lane.Pending != out.Pending || lane.Requeue != out.Requeue || lane.Total != out.Total || lane.Verified != out.Verified {
			t.Fatalf("live/public lane differs: live=%+v public=%+v", lane, out)
		}
	}
	for index, agent := range observed.Agents {
		if !reflect.DeepEqual(agent.Evidence, published.Agents[index].Evidence) {
			t.Fatalf("live/public agent evidence differs: live=%+v public=%+v", agent.Evidence, published.Agents[index].Evidence)
		}
	}
	if !reflect.DeepEqual(observed.Timeline, published.Timeline) || !reflect.DeepEqual(observed.Attempts, published.Attempts) {
		t.Fatal("live and static final lane/timeline/attempt counts differ")
	}
	for _, event := range published.Events {
		if event.Type == "result" && (event.Status == "failed" || event.Status == "rejected") && event.Reason != "" {
			t.Fatal("missing reason was invented")
		}
	}
	if os.Getenv("SESSION_EMPTY_REASON_FIXTURE_OUT") != "" {
		data, err := json.MarshalIndent(observed, "", "  ")
		if err != nil || os.WriteFile(filepath.Join(directory, "live-oracle.json"), data, 0600) != nil {
			t.Fatal("could not retain synthetic live oracle")
		}
	}
	t.Logf("synthetic regression: events=%d verified=%d completed=%d rejected=%d failed=%d omitted_reason=%d explicit_empty_reason=%d", len(observed.Events), observed.Verified, counts["completed"], counts["rejected"], counts["failed"], missing, explicit)
}

func TestSessionResultCounterReasonJoin(t *testing.T) {
	for _, status := range []string{"failed", "rejected"} {
		for _, reason := range []string{"", "write_failed", "hash_mismatch"} {
			want := status
			if reason != "" {
				want += ":" + reason
			}
			if got := sessionResultCountCode(status, reason); got != want || strings.HasSuffix(got, ":") {
				t.Fatalf("status=%q reason=%q got=%q want=%q", status, reason, got, want)
			}
		}
	}
	// Public reduction also guards directly supplied historical malformed keys;
	// this is projection only and does not invent an underlying failure reason.
	source := SessionSnapshot{Lanes: []SessionLane{{ID: "r1"}, {ID: "r2"}, {ID: "r3"}}, Agents: []SessionAgent{{ID: "a1"}}, Timeline: []SessionBucket{{LaneID: "r3", Counts: map[string]int{"failed:": 2, "rejected:": 1}}}}
	projected, err := publicReplayProjection(source)
	if err != nil || !reflect.DeepEqual(projected.Timeline[0].Counts, map[string]int{"failed": 2, "rejected": 1}) {
		t.Fatalf("defensive public reduction: projection=%+v err=%v", projected.Timeline, err)
	}
}

func TestTransferctlMetricLabelMissingReason(t *testing.T) {
	for _, test := range []struct{ reason, want string }{{"", "N/A"}, {"not_recorded", "N/A: not_recorded"}} {
		if got := formatMetric(evaluation.Metric{Reason: test.reason}); got != test.want {
			t.Fatalf("reason=%q got=%q want=%q", test.reason, got, test.want)
		}
	}
}
