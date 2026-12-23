package transferctl

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func sessionRealFixture(t *testing.T, id string) string {
	t.Helper()
	base := filepath.Join("testdata", "session")
	data, err := os.ReadFile(filepath.Join(base, "provenance.json"))
	if err != nil {
		t.Fatal(err)
	}
	var provenance struct {
		Fixtures []struct {
			ID          string `json:"id"`
			EventsSHA   string `json:"events_sha256"`
			ManifestSHA string `json:"manifest_sha256"`
			Original    bool   `json:"original_hash_chain_preserved"`
		} `json:"fixtures"`
	}
	if err = json.Unmarshal(data, &provenance); err != nil {
		t.Fatal(err)
	}
	wantEvents, wantManifest := "", ""
	for _, entry := range provenance.Fixtures {
		if entry.ID == id && entry.Original {
			wantEvents, wantManifest = entry.EventsSHA, entry.ManifestSHA
		}
	}
	if wantEvents == "" {
		t.Fatal("fixture is not original documented evidence")
	}
	f, err := os.Open(filepath.Join(base, id+".events.jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	events, err := io.ReadAll(io.LimitReader(gz, maxReplayBytes+1))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(events)
	if hex.EncodeToString(sum[:]) != wantEvents {
		t.Fatal("original event fixture SHA mismatch")
	}
	manifest, err := os.ReadFile(filepath.Join(base, id+".manifest.public.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum = sha256.Sum256(manifest)
	if hex.EncodeToString(sum[:]) != wantManifest {
		t.Fatal("public manifest fixture SHA mismatch")
	}
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "events.jsonl"), events, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "manifest.public.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSessionRealV3ReplayFixtures(t *testing.T) {
	for _, id := range []string{"normal", "blackhole", "before84", "malicious"} {
		t.Run(id, func(t *testing.T) {
			dir := sessionRealFixture(t, id)
			m, err := NewSessionModel(SessionOptions{ReplayDir: dir})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			s := sessionSnapshot(t, m)
			if s.Integrity.ChainStatus != "verified" || s.Integrity.MACStatus != "not_provided" || len(s.Lanes) != 3 {
				t.Fatalf("original fixture integrity=%+v lanes=%+v", s.Integrity, s.Lanes)
			}
			for _, lane := range s.Lanes {
				if lane.Total != 128 {
					t.Fatalf("fixture manifest total=%+v", lane)
				}
			}
			switch id {
			case "normal":
				if s.Verified != 3 {
					t.Fatalf("normal fixture=%+v", s.Lanes)
				}
			case "blackhole":
				if s.Verified != 2 || s.Lanes[0].State != "verified" || s.Lanes[1].State != "verified" || s.Lanes[2].State != "failed" || s.Lanes[2].Reason != "receiver_unreachable" {
					t.Fatalf("blackhole fixture=%+v", s.Lanes)
				}
			case "before84":
				if !sessionHasDiagnostic(s, "receiver_write_failed") || !sessionHasDiagnostic(s, "matching_failure_boundary") {
					t.Fatalf("missing 84-boundary hints=%+v", s.Diagnostics)
				}
				for _, lane := range s.Lanes {
					if lane.Completed != 84 || lane.State != "failed" {
						t.Fatalf("not the actual 84 boundary: %+v", lane)
					}
				}
			case "malicious":
				if s.Verified != 3 {
					t.Fatalf("malicious fixture lost healthy lanes: %+v", s.Lanes)
				}
				found := false
				for _, agent := range s.Agents {
					if agent.ID == "a4" {
						found = true
						if agent.State != "quarantined" || agent.Evidence["hash_mismatch"] != 3 || len(agent.History) < 2 || agent.SecurityTrust == nil || agent.OperationalReliability == nil {
							t.Fatalf("malicious agent view=%+v", agent)
						}
						if len(agent.Transitions) < 2 || agent.Transitions[0].Status != "deprioritized" || agent.Transitions[0].Reason != "security_evidence:hash_mismatch" {
							t.Fatalf("signed top-level deprioritization reason was lost: %+v", agent.Transitions)
						}
					}
				}
				if !found {
					t.Fatal("malicious agent missing")
				}
			}
			if len(s.Agents) != 4 {
				t.Fatalf("agent count=%d", len(s.Agents))
			}
			for _, a := range s.Agents {
				if len(a.History) == 0 {
					t.Fatalf("missing exact observed trust points for %s", a.ID)
				}
			}
			t.Logf("real fixture=%s lines=%d lanes=%d verified=%d attempts=%d trust agents=%d hints=%d", id, s.Integrity.Lines, len(s.Lanes), s.Verified, len(s.Attempts), len(s.Agents), len(s.Diagnostics))
		})
	}
}
