package transferctl

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/scheduler"
)

func diagnosisStage(t *testing.T, d ConsoleDiagnosis, category string) ConsoleDiagnosticStage {
	t.Helper()
	for _, stage := range d.Stages {
		if stage.Category == category {
			return stage
		}
	}
	t.Fatalf("missing stage %s", category)
	return ConsoleDiagnosticStage{}
}

func TestReplayDiagnosisLegacyTimeoutRemainsUnknown(t *testing.T) {
	f := newReplayFixture(t, false)
	published, timeout, legacy := f.block("task_published"), f.block("lease_timeout"), f.block("batch_result")
	legacy.Reason, legacy.Status = "receiver_receipt_verified", "pending"
	legacy.DurationMS = 65000
	f.write(t, published, timeout, legacy)
	page, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil {
		t.Fatal(err)
	}
	d := page.Diagnosis
	if d.RootCause != "unknown" || d.Completeness != "verified_prefix_terminal_unknown" || d.ObservedThrough != 4 || d.AuditDigest != page.Run.Digest || d.RunID != f.catalog.ids[0] {
		t.Fatal(d)
	}
	for _, stage := range []string{"persistence", "network_retry", "receiver_confirmation"} {
		if s := diagnosisStage(t, d, stage); s.State != "unknown" || s.Observations != 0 || s.Latest != nil {
			t.Fatalf("old missing fields became evidence: %+v", s)
		}
	}
	if s := diagnosisStage(t, d, "waiting_agent"); s.Latest.Code != "lease_timeout_observed" || !strings.Contains(s.Latest.Meaning, "cannot distinguish") || s.Latest.EventHash == "" || s.Latest.Sequence != 3 {
		t.Fatal(s)
	}
	if len(page.Events[3].DiagnosticSignals) != 0 {
		t.Fatal("legacy completed label or elapsed time invented a confirmation")
	}
}

func TestReplayDiagnosisBindsCapturedEvidenceAndSurvivesFiltering(t *testing.T) {
	f := newReplayFixture(t, false)
	suppressed := f.block("scheduler_suppressed")
	suppressed.Metrics["causal_trace"] = scheduler.CausalDecisionTrace{CaptureVersion: 1, Timestamp: f.plan.CreatedAt, Reason: "fallback_suppressed", Candidates: []scheduler.CandidateDecision{}}
	published := f.block("task_published")
	published.Attempt = 2
	published.Metrics["storage_timing_us"] = map[string]any{"prepublish_checkpoint": 42, "result_checkpoint": 0, "control_pulse": nil, "audit_event": "private-secret", "private_key": "private-secret"}
	failed := f.block("batch_result")
	failed.Metrics["result_authenticated"] = true
	failed.Metrics["verified_transition"] = false
	failed.Metrics["raw_result_status"] = "failed"
	failed.Metrics["operational_failure_kind"] = "transport"
	rejection := f.block("batch_result")
	rejection.Metrics["receipt_verification_verdict"] = "authenticated_rejected"
	rejection.Metrics["receipt_reason_code"] = "write_failed"
	rejection.Metrics["result_provenance"] = scheduler.ResultProvenance{Classification: "unknown_rejection_source"}
	confirmation := f.block("receiver_confirmation")
	confirmation.Status = "unconfirmed"
	confirmation.DurationMS = 7
	confirmation.Metrics["confirmation_stage"] = "file_final_status"
	confirmation.Metrics["confirmation_duration_ms"] = 7
	f.write(t, suppressed, published, failed, rejection, confirmation)
	page, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if page.Diagnosis.RootCause != "unknown" {
		t.Fatal("observations established a root cause")
	}
	if s := diagnosisStage(t, page.Diagnosis, "network_retry"); s.Observations != 2 || s.Latest.Code != "authenticated_transport_failure_report" || s.Latest.Sequence != 4 {
		t.Fatal(s)
	}
	if s := diagnosisStage(t, page.Diagnosis, "persistence"); s.Observations != 2 || s.Latest.Code != "authenticated_receiver_write_rejection" {
		t.Fatal(s)
	}
	timing := page.Events[2].DiagnosticSignals[2]
	if !reflect.DeepEqual(timing.TimingsUS, map[string]int64{"prepublish_checkpoint": 42, "result_checkpoint": 0}) || !strings.Contains(timing.Meaning, "not pure disk") {
		t.Fatal(timing)
	}
	if s := diagnosisStage(t, page.Diagnosis, "receiver_confirmation"); s.Latest.Code != "file_final_status_unconfirmed" || s.Latest.DurationMS == nil || *s.Latest.DurationMS != 7 {
		t.Fatal(s)
	}
	if page.Events[5].Status != "unconfirmed" {
		t.Fatal("captured Receiver outcome erased from replay status", page.Events[5])
	}
	filtered, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{Kind: "allocation", Cursor: 2, Digest: page.Run.Digest})
	if err != nil || !reflect.DeepEqual(filtered.Diagnosis, page.Diagnosis) {
		t.Fatal("diagnosis lost verified evidence outside page/filter", err)
	}
	encoded, _ := json.Marshal(page.Diagnosis)
	for _, private := range []string{f.root, string(f.key), "private-secret", "private_key", "raw_result_reason", "audit_mac", "agent_id"} {
		if strings.Contains(string(encoded), private) {
			t.Fatalf("diagnosis exposed private or unbound value %s", private)
		}
	}
}

func TestDiagnosticNetworkEvidenceRequiresAuthenticatedCurrentFailedResult(t *testing.T) {
	for _, change := range []string{"legacy", "unauthenticated", "duplicate", "completed", "unavailable", "unverified_transition", "valid"} {
		t.Run(change, func(t *testing.T) {
			e := metrics.Event{Type: "batch_result", Metrics: map[string]any{"result_authenticated": true, "verified_transition": false, "raw_result_status": "failed", "operational_failure_kind": "transport"}}
			switch change {
			case "legacy":
				delete(e.Metrics, "operational_failure_kind")
			case "unauthenticated":
				e.Metrics["result_authenticated"] = false
			case "duplicate":
				e.Metrics["duplicate_result"] = true
			case "completed":
				e.Metrics["raw_result_status"] = "completed"
			case "unavailable":
				e.Metrics["operational_failure_kind"] = "unavailable"
			case "unverified_transition":
				delete(e.Metrics, "verified_transition")
			}
			signals := diagnosticSignals(e, ConsoleReplayEvent{Sequence: 1})
			if (len(signals) == 1) != (change == "valid") {
				t.Fatal(change, signals)
			}
		})
	}
}

func TestDiagnosticMeasurementsRejectAmbiguousNumbersAndAbsence(t *testing.T) {
	for _, value := range []any{nil, "100", -1, 1.5, math.NaN(), math.Inf(1), float64(1 << 53), json.Number("1.5")} {
		if _, ok := diagnosticInteger(value); ok {
			t.Fatalf("invalid measurement accepted: %v", value)
		}
	}
	if value, ok := diagnosticInteger(0); !ok || value != 0 {
		t.Fatal("explicit measured zero discarded")
	}
	e := metrics.Event{Type: "receiver_confirmation", Status: "started", DurationMS: 0, Metrics: map[string]any{"confirmation_stage": "batch_attestation"}}
	signals := diagnosticSignals(e, ConsoleReplayEvent{Sequence: 1, Timestamp: time.Now()})
	if len(signals) != 1 || signals[0].DurationMS != nil {
		t.Fatal("started operation acquired synthetic elapsed duration", signals)
	}
	e.Status = "unconfirmed"
	signals = diagnosticSignals(e, ConsoleReplayEvent{Sequence: 1})
	if len(signals) != 1 || signals[0].DurationMS != nil {
		t.Fatal("omitted duration became measured zero", signals)
	}
	e.Metrics["confirmation_duration_ms"] = 0
	signals = diagnosticSignals(e, ConsoleReplayEvent{Sequence: 1})
	if len(signals) != 1 || signals[0].DurationMS == nil || *signals[0].DurationMS != 0 {
		t.Fatal("explicit measured sub-millisecond zero lost", signals)
	}
}

func TestReplayDiagnosisHTTPAuthenticatesAndRejectsBrowserPaths(t *testing.T) {
	f := newReplayFixture(t, false)
	f.write(t, f.block("task_published"))
	token := strings.Repeat("a", 43)
	h, err := NewConsoleHandlerWithFeatures(&consoleTestSource{}, []byte(token), "127.0.0.1:8787", ConsoleFeatures{Replay: f.catalog})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/replays/" + f.catalog.ids[0] + "/diagnosis"
	if w := consoleRequest(h, "GET", path, "", nil, ""); w.Code != 401 {
		t.Fatal("unauthenticated diagnosis allowed", w.Code)
	}
	login := consoleRequest(h, "POST", "/api/session", `{"token":"`+token+`"}`, nil, "")
	cookie := login.Result().Cookies()[0]
	w := consoleRequest(h, "GET", path, "", cookie, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var diagnosis ConsoleDiagnosis
	if err := json.Unmarshal(w.Body.Bytes(), &diagnosis); err != nil || diagnosis.RootCause != "unknown" {
		t.Fatal(err, diagnosis)
	}
	for _, query := range []string{"?path=C:/private", "?cursor=1", "?task=foreign", "?kind=allocation", "?digest=x&digest=y"} {
		if w := consoleRequest(h, "GET", path+query, "", cookie, ""); w.Code != 400 {
			t.Fatal("untrusted diagnosis query accepted", query, w.Code)
		}
	}
	if w := consoleRequest(h, "GET", path+"?digest=changed", "", cookie, ""); w.Code != 409 {
		t.Fatal("diagnosis digest mismatch accepted", w.Code)
	}
	if w := consoleRequest(h, "POST", path, "{}", cookie, ""); w.Code != 403 {
		t.Fatal("diagnosis mutation bypassed CSRF", w.Code)
	}
}

func TestReplayReceiverConfirmationRejectsUnboundOrMixedScope(t *testing.T) {
	for _, stage := range []string{"file_final_status", "batch_attestation", "completion_verification"} {
		t.Run(stage, func(t *testing.T) {
			f := newReplayFixture(t, false)
			e := f.block("receiver_confirmation")
			e.Status = "verified"
			e.Metrics["confirmation_stage"] = stage
			if stage == "file_final_status" {
				delete(e.Metrics, "task_id")
				e.SessionID = f.plan.BatchID
			}
			f.write(t, e)
			if _, err := f.catalog.Page(context.Background(), f.catalog.ids[0], ConsoleReplayQuery{}); replayErrCode(err) != "replay_event_identity_failed" {
				t.Fatal("unbound confirmation accepted", err)
			}
		})
	}
}
