package transferctl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sessionPublicJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSessionOSMetadataFallbackAndExactProduct(t *testing.T) {
	for _, tc := range []struct {
		name, hosts, checks, os, detail, warning string
	}{
		{name: "not recorded"},
		{name: "hosts snapshot", hosts: `{"hosts":[{"id":"r1","os":"linux","ssh_user":"never-display","workdir":"/never/display"}]}`, os: "linux"},
		{name: "read only fallback", checks: `{"read_only":true,"hosts":{"r1":{"ok":true,"os":"windows","product_name":"Windows 10 IoT Enterprise LTSC 2024"}}}`, os: "windows", detail: "Windows 10 IoT Enterprise LTSC 2024"},
		{name: "Linux product with fixed brand slash", checks: `{"read_only":true,"hosts":{"r1":{"ok":true,"os":"linux","product_name":"Debian GNU/Linux 13 (trixie)"}}}`, os: "linux", detail: "Debian GNU/Linux 13 (trixie)"},
		{name: "hosts with product", hosts: `{"hosts":[{"id":"r1","os":"windows"}]}`, checks: `{"read_only":true,"hosts":{"r1":{"ok":true,"os":"windows","product_name":"Windows 10 IoT Enterprise LTSC 2024"}}}`, os: "windows", detail: "Windows 10 IoT Enterprise LTSC 2024"},
		{name: "hosts wins conflict", hosts: `{"hosts":[{"id":"r1","os":"linux"}]}`, checks: `{"read_only":true,"hosts":{"r1":{"ok":true,"os":"windows","product_name":"Windows 10 Pro"}}}`, os: "linux", warning: "public_os_metadata_conflict"},
		{name: "enrollment read only receipt", checks: `{"host_id":"r1","read_only_check":{"ok":true,"os":"windows","product_name":"Windows 10 Pro"}}`, os: "windows", detail: "Windows 10 Pro"},
		{name: "untrusted arbitrary product excluded", checks: `{"read_only":true,"hosts":{"r1":{"ok":true,"os":"windows","product_name":"Windows C:\\private\\path"}}}`, os: "windows"},
		{name: "failed read only excluded", checks: `{"read_only":true,"hosts":{"r1":{"ok":false,"os":"windows","product_name":"Windows 10 Pro"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "events.jsonl")
			sessionWrite(t, path, sessionEncodeEvents(t, sessionTestEvents(), nil))
			o := SessionOptions{EventsPath: path}
			if tc.hosts != "" {
				o.HostsPath = filepath.Join(dir, "scenario.hosts.json")
				if err := os.WriteFile(o.HostsPath, []byte(tc.hosts), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.checks != "" {
				o.ReadOnlyPath = filepath.Join(dir, "check-receipt.json")
				if err := os.WriteFile(o.ReadOnlyPath, []byte(tc.checks), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			m, err := NewSessionModel(o)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			s := sessionSnapshot(t, m)
			if s.Lanes[0].OS != tc.os || s.Lanes[0].OSDetail != tc.detail || s.Integrity.ChainStatus != "verified" {
				t.Fatalf("OS metadata: %+v integrity=%+v", s.Lanes[0], s.Integrity)
			}
			if tc.warning != "" && !strings.Contains(strings.Join(s.Warnings, ","), tc.warning) {
				t.Fatalf("missing conflict warning: %v", s.Warnings)
			}
			data, _ := json.Marshal(s)
			for _, forbidden := range []string{"never-display", "/never/display", `private\\path`} {
				if strings.Contains(string(data), forbidden) {
					t.Fatalf("raw metadata leaked: %s", forbidden)
				}
			}
		})
	}
}

func TestSessionOSMetadataScenarioSnapshotDiscovery(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "scenario-runs", "20261020T010101Z-deadbeef")
	records := filepath.Join(base, "scenario-records")
	for _, dir := range []string{root, records} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sessionWrite(t, filepath.Join(root, "events.jsonl"), sessionEncodeEvents(t, sessionTestEvents(), nil))
	sessionPublicJSON(t, filepath.Join(records, filepath.Base(root)+".hosts.json"), map[string]any{"hosts": []any{map[string]any{"id": "r1", "os": "linux"}, map[string]any{"id": "r3", "os": "windows"}}})
	m, err := NewSessionModel(SessionOptions{ReplayDir: root})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Lanes) != 3 || s.Lanes[0].OS != "linux" || s.Lanes[1].OS != "" || s.Lanes[2].OS != "windows" {
		t.Fatalf("scenario OS discovery: %+v", s.Lanes)
	}
}

func TestSessionOSMetadataUsesConsistentLongLaneAliases(t *testing.T) {
	dir := t.TempDir()
	first, second := "receiver-with-a-long-identifier-a", "receiver-with-a-long-identifier-b"
	events := sessionTestEvents()[:1]
	events[0].Metrics["receivers"] = []string{first, second}
	sessionWrite(t, filepath.Join(dir, "events.jsonl"), sessionEncodeEvents(t, events, nil))
	hostPath, readPath := filepath.Join(dir, "hosts.json"), filepath.Join(dir, "read-only.json")
	sessionPublicJSON(t, hostPath, map[string]any{"hosts": []any{map[string]any{"id": first, "os": "linux"}, map[string]any{"id": second, "os": "windows"}}})
	sessionPublicJSON(t, readPath, map[string]any{"read_only": true, "hosts": map[string]any{second: map[string]any{"ok": true, "os": "windows", "product_name": "Windows 10 Pro"}}})
	m, err := NewSessionModel(SessionOptions{ReplayDir: dir, HostsPath: hostPath, ReadOnlyPath: readPath})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Lanes) != 2 || s.Lanes[0].ID == s.Lanes[1].ID {
		t.Fatalf("distinct long aliases lost: %+v", s.Lanes)
	}
	for _, lane := range s.Lanes {
		switch lane.ID {
		case sessionID(first):
			if lane.OS != "linux" || lane.OSDetail != "" {
				t.Fatalf("first metadata: %+v", lane)
			}
		case sessionID(second):
			if lane.OS != "windows" || lane.OSDetail != "Windows 10 Pro" {
				t.Fatalf("second metadata: %+v", lane)
			}
		default:
			t.Fatal("unexpected lane alias")
		}
	}
}

func TestSessionOSMetadataRejectsAmbiguityAndBounds(t *testing.T) {
	for _, document := range []string{
		`{"hosts":[{"id":"r1","os":"linux"},{"id":"r1","os":"windows"}]}`,
		`{"hosts":[{"id":"r1","os":"linux","os":"windows"}]}`,
		`{"hosts":[{"id":"r1","os":"other"}]}`,
		strings.Repeat(" ", sessionMetadataLimit+1),
	} {
		path := filepath.Join(t.TempDir(), "hosts.json")
		if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sessionHostsMetadata(path); err == nil {
			t.Fatal("invalid or oversized metadata accepted")
		}
	}
}

func TestSessionOSMetadataDoesNotReadLinkedFile(t *testing.T) {
	dir := t.TempDir()
	actual, linked := filepath.Join(dir, "actual.json"), filepath.Join(dir, "hosts.json")
	sessionPublicJSON(t, actual, map[string]any{"hosts": []any{map[string]any{"id": "r1", "os": "linux"}}})
	if err := os.Symlink(actual, linked); err != nil {
		t.Skip("local account cannot create symlinks")
	}
	if _, err := sessionHostsMetadata(linked); err == nil {
		t.Fatal("linked metadata file accepted")
	}
}

func TestSessionStructuredTransitionReasonAndMissingValue(t *testing.T) {
	for _, reason := range []string{"security_evidence:hash_mismatch", "operational_evidence:network_failure", "security_failure_during_probation:hash_mismatch", ""} {
		if got := sessionReason(reason); got != reason {
			t.Fatalf("reason %q changed to %q", reason, got)
		}
	}
	for _, reason := range []string{"/home/operator/private.key:secret", "security_evidence:hash_mismatch:extra", "other:reason"} {
		if got := sessionReason(reason); got != "unknown" {
			t.Fatalf("unsafe reason accepted: %q", got)
		}
	}
}

func TestSessionDiagnosticsReportsAllEvaluatedRules(t *testing.T) {
	dir := t.TempDir()
	sessionWrite(t, filepath.Join(dir, "events.jsonl"), sessionEncodeEvents(t, sessionTestEvents(), nil))
	m, err := NewSessionModel(SessionOptions{ReplayDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := sessionSnapshot(t, m)
	if len(s.Diagnostics) != 0 || len(s.DiagnosticRules) != 5 {
		t.Fatalf("evaluated rules=%+v triggered=%+v", s.DiagnosticRules, s.Diagnostics)
	}
	seen := map[string]bool{}
	for _, rule := range s.DiagnosticRules {
		if rule.Code == "" || rule.Description == "" || seen[rule.Code] {
			t.Fatal("empty or duplicate rule")
		}
		seen[rule.Code] = true
		for _, r := range rule.Description {
			if r > 127 {
				t.Fatal("default rule description is not English")
			}
		}
	}
}

func TestSessionLiveBeforeEventFileExistsAndAfterDisappearance(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	m, err := NewSessionModel(SessionOptions{EventsPath: path, CheckpointDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	empty := sessionSnapshot(t, m)
	if empty.Integrity.ChainStatus != "empty" || empty.Integrity.MACStatus == "verified" || len(empty.Events) != 0 || !strings.Contains(strings.Join(empty.Warnings, ","), "events_not_created_yet") {
		t.Fatalf("before creation: %+v", empty)
	}
	lines := sessionEncodeEvents(t, sessionTestEvents(), nil)
	sessionWrite(t, path, lines)
	first := sessionSnapshot(t, m)
	if first.Integrity.ChainStatus != "verified" || len(first.Events) != len(lines) || strings.Contains(strings.Join(first.Warnings, ","), "events_not_created_yet") {
		t.Fatalf("after creation: integrity=%+v events=%d warnings=%v", first.Integrity, len(first.Events), first.Warnings)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	missing := sessionSnapshot(t, m)
	if missing.Integrity.ChainStatus != "incomplete" || len(missing.Events) != len(first.Events) {
		t.Fatalf("missing historical file: %+v", missing.Integrity)
	}
	sessionWrite(t, path, lines)
	resumed := sessionSnapshot(t, m)
	if resumed.Integrity.ChainStatus == "verified" {
		t.Fatal("missing history silently returned to verified")
	}
}
