package transferctl

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func verifyPublicBundle(t *testing.T, bundle PublicReplayBundle) (SessionSnapshot, PublicReplayClaims) {
	t.Helper()
	var snapshot SessionSnapshot
	var attestation PublicReplayAttestation
	var claims PublicReplayClaims
	if json.Unmarshal(bundle.Snapshot, &snapshot) != nil || json.Unmarshal(bundle.Attestation, &attestation) != nil || json.Unmarshal([]byte(attestation.Statement), &claims) != nil {
		t.Fatal("invalid public bundle JSON")
	}
	key, keyErr := hex.DecodeString(attestation.PublicKey)
	signature, signatureErr := hex.DecodeString(attestation.Signature)
	if keyErr != nil || signatureErr != nil || !publicReplayTestSignature(attestation, key, signature) {
		t.Fatal("public statement signature invalid")
	}
	if claims.Algorithm != PublicReplaySignatureAlgorithm || claims.SnapshotSHA256 != publicReplayDigest(bundle.Snapshot) || claims.OriginalChain != "verified" || claims.OriginalMAC != "verified_at_export" || claims.Provenance != "self_signed_export_statement_not_independent_identity" {
		t.Fatal("statement does not bind the snapshot or misstates its trust boundary")
	}
	scanner := bufio.NewScanner(bytes.NewReader(bundle.Events))
	previous, first := "", ""
	index := 0
	for scanner.Scan() {
		index++
		var record PublicReplayEvent
		if json.Unmarshal(scanner.Bytes(), &record) != nil || record.Sequence != index || record.PreviousHash != previous {
			t.Fatal("derived event ordering invalid")
		}
		want := publicReplayDigest([]byte(PublicReplayEventDomain + previous + "\n" + record.Payload))
		if record.EventHash != want {
			t.Fatal("derived event hash invalid")
		}
		var event SessionEvent
		if json.Unmarshal([]byte(record.Payload), &event) != nil || !reflect.DeepEqual(event, snapshot.Events[index-1]) {
			t.Fatal("derived event and snapshot disagree")
		}
		if first == "" {
			first = want
		}
		previous = want
	}
	if scanner.Err() != nil || index != len(snapshot.Events) || index != claims.DerivedEventCount || claims.DerivedFirstHash != first || claims.DerivedLastHash != previous {
		t.Fatal("derived chain count/endpoints differ")
	}
	return snapshot, claims
}

func publicReplayTestSignature(attestation PublicReplayAttestation, key, signature []byte) bool {
	if attestation.Algorithm != PublicReplaySignatureAlgorithm || len(key) != 65 || key[0] != 4 || len(signature) != 64 {
		return false
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), key)
	if x == nil || y == nil {
		return false
	}
	var claims PublicReplayClaims
	if json.Unmarshal([]byte(attestation.Statement), &claims) != nil || claims.Algorithm != PublicReplaySignatureAlgorithm {
		return false
	}
	digest := sha256.Sum256([]byte(attestation.Statement))
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
}

func TestPublicReplaySignatureAlgorithmAndStatementBinding(t *testing.T) {
	directory := sessionRealFixture(t, "normal")
	bundle, err := ExportPublicReplay(context.Background(), SessionOptions{ReplayDir: directory, Secret: []byte("dev-secret")})
	if err != nil {
		t.Fatal(err)
	}
	var original PublicReplayAttestation
	if json.Unmarshal(bundle.Attestation, &original) != nil {
		t.Fatal("invalid exported statement")
	}
	key, _ := hex.DecodeString(original.PublicKey)
	signature, _ := hex.DecodeString(original.Signature)
	if !publicReplayTestSignature(original, key, signature) {
		t.Fatal("valid ECDSA statement rejected")
	}
	for _, name := range []string{"algorithm", "statement", "signature", "public-key"} {
		t.Run(name, func(t *testing.T) {
			attestation := original
			public := append([]byte(nil), key...)
			value := append([]byte(nil), signature...)
			switch name {
			case "algorithm":
				attestation.Algorithm = "unapproved_algorithm"
			case "statement":
				attestation.Statement = strings.Replace(attestation.Statement, `"original_chain":"verified"`, `"original_chain":"failed"`, 1)
			case "signature":
				value[0] ^= 1
			case "public-key":
				public[0] = 2
			}
			if publicReplayTestSignature(attestation, public, value) {
				t.Fatal("modified proof was accepted")
			}
		})
	}
}

func TestPublicReplayRealFixturesAuthenticateAndRetainCounts(t *testing.T) {
	oracle := map[string]any{}
	for _, name := range []string{"normal", "malicious", "blackhole", "before84"} {
		t.Run(name, func(t *testing.T) {
			directory := sessionRealFixture(t, name)
			options := SessionOptions{ReplayDir: directory, Secret: []byte("dev-secret")} // public fixture value
			model, err := NewSessionModel(options)
			if err != nil {
				t.Fatal(err)
			}
			original, err := model.Snapshot(context.Background())
			model.Close()
			if err != nil || original.Integrity.MACStatus != "verified" {
				t.Fatal("original fixture MAC was not verified")
			}
			bundle, err := ExportPublicReplay(context.Background(), options)
			if err != nil {
				t.Fatal(err)
			}
			published, claims := verifyPublicBundle(t, bundle)
			if claims.EventCount != original.Integrity.Lines || published.Verified != original.Verified || len(published.Events) != len(original.Events) || len(published.Attempts) != len(original.Attempts) {
				t.Fatal("published source event/lane/attempt counts differ")
			}
			for index, lane := range original.Lanes {
				out := published.Lanes[index]
				if out.ID != lane.ID || out.Completed != lane.Completed || out.Rejected != lane.Rejected || out.Failed != lane.Failed || out.Pending != lane.Pending || out.Requeue != lane.Requeue || out.Total != lane.Total || out.State != lane.State || out.Reason != lane.Reason {
					t.Fatalf("lane counts/state changed: original=%+v published=%+v", lane, out)
				}
			}
			for index, agent := range original.Agents {
				out := published.Agents[index]
				if out.ID != agent.ID || out.State != agent.State || !reflect.DeepEqual(out.Evidence, agent.Evidence) || !reflect.DeepEqual(out.SecurityTrust, agent.SecurityTrust) || !reflect.DeepEqual(out.OperationalReliability, agent.OperationalReliability) {
					t.Fatalf("agent evidence changed: original=%+v published=%+v", agent, out)
				}
			}
			if !reflect.DeepEqual(original.Timeline, published.Timeline) {
				t.Fatal("timeline category counts changed")
			}
			if len(original.Diagnostics) != len(published.Diagnostics) {
				t.Fatal("diagnostic rule results changed")
			}
			// An optional test-only oracle lets browser tests compare against
			// the authenticated live-model projection, not the export itself.
			lanes := []map[string]any{}
			for _, lane := range original.Lanes {
				lanes = append(lanes, map[string]any{"id": lane.ID, "state": lane.State, "reason": lane.Reason,
					"completed": lane.Completed, "rejected": lane.Rejected, "failed": lane.Failed, "pending": lane.Pending,
					"requeue": lane.Requeue, "total": lane.Total, "verified": lane.Verified})
			}
			agents := []map[string]any{}
			for _, agent := range original.Agents {
				agents = append(agents, map[string]any{"id": agent.ID, "state": agent.State, "security_trust": agent.SecurityTrust,
					"operational_reliability": agent.OperationalReliability, "evidence": agent.Evidence})
			}
			oracle[name] = map[string]any{"lanes": lanes, "agents": agents, "timeline": original.Timeline,
				"attempt_count": len(original.Attempts), "event_count": len(original.Events), "verified": original.Verified}
			joined := strings.ToLower(string(bundle.Snapshot) + string(bundle.Events) + string(bundle.Attestation))
			for _, forbidden := range []string{"dev-secret", "audit_mac", "transfer-secret", "private_key", "envelope", "capdemo", "/root/", `c:\`, "192.0.2.", "198.51.100.", "as64500"} {
				if strings.Contains(joined, forbidden) {
					t.Fatalf("public bundle contains forbidden marker %q", forbidden)
				}
			}
			t.Logf("fixture=%s verified=%d event_count=%d attempts=%d original_MAC=verified", name, published.Verified, claims.EventCount, len(published.Attempts))
		})
	}
	if output := os.Getenv("PUBLIC_REPLAY_ORACLE_OUTPUT"); output != "" && !t.Failed() {
		if !filepath.IsAbs(output) {
			t.Fatal("public oracle output must be an explicit absolute path")
		}
		data, err := json.MarshalIndent(oracle, "", "  ")
		if err != nil {
			t.Fatal("public oracle encoding failed")
		}
		stream, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("public oracle output already exists or is unavailable")
		}
		_, writeErr := stream.Write(append(data, '\n'))
		syncErr, closeErr := stream.Sync(), stream.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			t.Fatal("public oracle output write failed")
		}
	}
}

func TestPublicReplayRejectsOriginalAuthenticationAndIncompleteEvidence(t *testing.T) {
	for _, name := range []string{"missing-key", "wrong-key", "tampered", "deleted-line", "partial-line", "manifest-tampered"} {
		t.Run(name, func(t *testing.T) {
			directory := sessionRealFixture(t, "malicious")
			key := []byte("dev-secret")
			if name == "missing-key" {
				key = nil
			}
			if name == "wrong-key" {
				key = []byte("wrong-local-fixture-value")
			}
			path := filepath.Join(directory, "events.jsonl")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "tampered":
				data = bytes.Replace(data, []byte(`"status":"completed"`), []byte(`"status":"rejected"`), 1)
			case "deleted-line":
				data = data[bytes.IndexByte(data, '\n')+1:]
			case "partial-line":
				// Missing LF alone is valid JSONL in the existing replay reader;
				// truncate the JSON itself to model an unfinished original event.
				data = data[:len(data)-10]
			}
			if os.WriteFile(path, data, 0600) != nil {
				t.Fatal("could not prepare negative test")
			}
			if name == "manifest-tampered" {
				path := filepath.Join(directory, "manifest.public.json")
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var value map[string]any
				if json.Unmarshal(data, &value) != nil {
					t.Fatal("invalid source manifest")
				}
				value["total_file_size"] = float64(1)
				data, _ = json.Marshal(value)
				if os.WriteFile(path, data, 0600) != nil {
					t.Fatal("could not alter test manifest")
				}
			}
			out := filepath.Join(directory, "candidate")
			if WritePublicReplay(context.Background(), SessionOptions{ReplayDir: directory, Secret: key}, out) == nil {
				t.Fatal("invalid original evidence was published")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("authentication failure produced a public artifact")
			}
		})
	}
}

func TestPublicReplayProjectionUsesIdentityAliasesAndExactPublicCodes(t *testing.T) {
	now := time.Date(2026, 10, 21, 1, 2, 3, 0, time.UTC)
	source := SessionSnapshot{StartedAt: now, Lanes: []SessionLane{{ID: "private-linux-host", OS: "linux", OSDetail: "private-account"}, {ID: "private-vps-2"}, {ID: "private-win-host", OS: "windows"}},
		Agents:   []SessionAgent{{ID: "private-user-agent", State: "healthy", History: []SessionTrustPoint{}, Evidence: map[string]int{"private_hostname": 2}}},
		Events:   []SessionEvent{{Sequence: 1, Timestamp: now, LaneID: "private-win-host", AgentID: "private-user-agent", Type: "result", Status: "failed", Reason: "private_hostname"}},
		Attempts: []SessionAttempt{}, Markers: []SessionEvent{}, Timeline: []SessionBucket{}, Diagnostics: []SessionDiagnostic{}}
	out, err := publicReplayProjection(source)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(out)
	if strings.Contains(string(data), "private") || out.Events[0].LaneID != "r3" || out.Events[0].AgentID != "a1" || out.Events[0].Reason != "not_recorded" || out.Agents[0].Evidence["not_recorded"] != 2 {
		t.Fatal("public identities or codes were inferred from private free text")
	}
	if source.Events[0].Reason != "private_hostname" || source.Lanes[0].OSDetail != "private-account" {
		t.Fatal("publication mutated source observations")
	}
}

func TestPublicReplayExistingOutputNeverReplaced(t *testing.T) {
	directory := sessionRealFixture(t, "normal")
	out := filepath.Join(directory, "already-exists")
	if os.Mkdir(out, 0700) != nil || os.WriteFile(filepath.Join(out, "sentinel"), []byte("keep"), 0600) != nil {
		t.Fatal("output preparation failed")
	}
	if WritePublicReplay(context.Background(), SessionOptions{ReplayDir: directory, Secret: []byte("dev-secret")}, out) == nil {
		t.Fatal("existing output replaced")
	}
	if data, _ := os.ReadFile(filepath.Join(out, "sentinel")); string(data) != "keep" {
		t.Fatal("existing output changed")
	}
}

func TestPublicReplayPreparedManifestFilenameAndConflictingHeader(t *testing.T) {
	directory := sessionRealFixture(t, "normal")
	publicPath := filepath.Join(directory, "manifest.public.json")
	fullPath := filepath.Join(directory, "manifest.json")
	data, err := os.ReadFile(publicPath)
	if err != nil || os.Rename(publicPath, fullPath) != nil {
		t.Fatal("could not prepare real demo filename")
	}
	bundle, err := ExportPublicReplay(context.Background(), SessionOptions{ReplayDir: directory, Secret: []byte("dev-secret")})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, _ := verifyPublicBundle(t, bundle)
	if snapshot.Verified != 3 {
		t.Fatal("prepared source projection changed")
	}
	var header map[string]any
	if json.Unmarshal(data, &header) != nil {
		t.Fatal("invalid test manifest")
	}
	header["total_chunks"] = float64(129)
	data, _ = json.Marshal(header)
	if os.WriteFile(publicPath, data, 0600) != nil {
		t.Fatal("could not prepare conflicting header")
	}
	if _, err := ExportPublicReplay(context.Background(), SessionOptions{ReplayDir: directory, Secret: []byte("dev-secret")}); err == nil {
		t.Fatal("conflicting public and authenticated full headers were accepted")
	}
}
