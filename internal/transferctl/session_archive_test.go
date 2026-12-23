package transferctl

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

type sessionArchiveMember struct {
	name  string
	data  []byte
	mode  os.FileMode
	attrs uint32
	flags uint16
}

func sessionArchivePayload(t *testing.T, key []byte) map[string][]byte {
	t.Helper()
	payload := map[string][]byte{}
	id := "20261020T020000Z-archive"
	var events []byte
	for _, line := range sessionEncodeEvents(t, sessionTestEvents(), key) {
		events = append(events, line...)
	}
	payload["scenario-runs/"+id+"/events.jsonl"] = events
	payload["scenario-runs/"+id+"/manifest.public.json"] = []byte(`{"session_id":"test-session","total_chunks":1}`)
	payload["scenario-records/"+id+".hosts.json"] = []byte(`{"hosts":[{"id":"r1","os":"linux"},{"id":"r2","os":"linux"},{"id":"r3","os":"windows"}]}`)
	return payload
}

func sessionArchiveMembers(t *testing.T, payload map[string][]byte) []sessionArchiveMember {
	t.Helper()
	paths := make([]string, 0, len(payload))
	for name := range payload {
		paths = append(paths, name)
	}
	sort.Strings(paths)
	rows := make([]sessionExportFile, 0, len(paths))
	members := make([]sessionArchiveMember, 0, len(paths)+2)
	sums := []string{}
	for _, name := range paths {
		data := payload[name]
		digest := fmt.Sprintf("%x", sha256.Sum256(data))
		rows = append(rows, sessionExportFile{Path: name, SHA256: digest, Bytes: int64(len(data))})
		members = append(members, sessionArchiveMember{name: name, data: data, mode: 0600})
		sums = append(sums, digest+"  "+name)
	}
	inventory, err := json.Marshal(sessionExportInventory{Schema: "capstone-session-export-v1", ScenarioID: "20261020T020000Z-archive", ExportedUTC: "2026-10-20T02:00:00Z", Files: rows})
	if err != nil {
		t.Fatal(err)
	}
	members = append(members, sessionArchiveMember{name: "session-export.json", data: inventory, mode: 0600})
	sums = append(sums, fmt.Sprintf("%x", sha256.Sum256(inventory))+"  session-export.json")
	sort.Strings(sums)
	members = append(members, sessionArchiveMember{name: "SHA256SUMS", data: []byte(strings.Join(sums, "\n") + "\n"), mode: 0600})
	return members
}

func sessionWriteArchive(t *testing.T, members []sessionArchiveMember) (string, []byte) {
	t.Helper()
	var output bytes.Buffer
	w := zip.NewWriter(&output)
	for _, member := range members {
		header := &zip.FileHeader{Name: member.name, Method: zip.Deflate, Flags: member.flags}
		header.SetMode(member.mode)
		header.ExternalAttrs |= member.attrs
		file, err := w.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = file.Write(member.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(t.TempDir(), "public-session.zip")
	data := output.Bytes()
	if err := os.WriteFile(filename, data, 0600); err != nil {
		t.Fatal(err)
	}
	return filename, data
}

func sessionArchiveRefreshSums(members []sessionArchiveMember) {
	lines := []string{}
	for _, member := range members {
		if member.name != "SHA256SUMS" {
			lines = append(lines, fmt.Sprintf("%x  %s", sha256.Sum256(member.data), member.name))
		}
	}
	sort.Strings(lines)
	for i := range members {
		if members[i].name == "SHA256SUMS" {
			members[i].data = []byte(strings.Join(lines, "\n") + "\n")
		}
	}
}

func TestSessionArchiveReplayChainMACAndPrivateCleanup(t *testing.T) {
	key := []byte("public-archive-unit-audit-value")
	filename, original := sessionWriteArchive(t, sessionArchiveMembers(t, sessionArchivePayload(t, key)))
	archive, err := OpenSessionArchive(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	root := archive.root
	if filepath.Dir(root) != filepath.Clean(os.TempDir()) || !strings.HasPrefix(filepath.Base(root), "transfer-session-replay-") {
		t.Fatal("extraction scope escaped")
	}
	options := archive.Options
	options.Secret = key
	model, err := NewSessionModel(options)
	if err != nil {
		t.Fatal(err)
	}
	s := sessionSnapshot(t, model)
	model.Close()
	if s.Mode != "replay" || s.Integrity.ChainStatus != "verified" || s.Integrity.MACStatus != "verified" || len(s.Lanes) != 3 || s.Lanes[2].OS != "windows" {
		t.Fatalf("replay=%+v lanes=%+v", s.Integrity, s.Lanes)
	}
	options.Secret = nil
	model, err = NewSessionModel(options)
	if err != nil {
		t.Fatal(err)
	}
	if got := sessionSnapshot(t, model).Integrity.MACStatus; got != "not_provided" {
		t.Fatal(got)
	}
	model.Close()
	options.Secret = []byte("different-public-test-key")
	model, err = NewSessionModel(options)
	if err != nil {
		t.Fatal(err)
	}
	if got := sessionSnapshot(t, model).Integrity.MACStatus; got != "failed" {
		t.Fatal(got)
	}
	model.Close()
	after, err := os.ReadFile(filename)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatal("input ZIP was modified")
	}
	if err = archive.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("temporary extraction not removed")
	}
	if err = archive.Close(); err != nil {
		t.Fatal("cleanup is not idempotent")
	}
}

func TestSessionArchiveDigestDoesNotAuthenticateTamperedEvents(t *testing.T) {
	payload := sessionArchivePayload(t, nil)
	name := "scenario-runs/20261020T020000Z-archive/events.jsonl"
	payload[name] = bytes.Replace(payload[name], []byte(`"reason":"lease_timeout"`), []byte(`"reason":"modified_timeout"`), 1)
	filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
	archive, err := OpenSessionArchive(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	model, err := NewSessionModel(archive.Options)
	if err != nil {
		t.Fatal(err)
	}
	defer model.Close()
	if s := sessionSnapshot(t, model); s.Integrity.ChainStatus != "broken" || s.Integrity.FirstBreakLine != 3 {
		t.Fatalf("rewritten ZIP digests masked event tampering: %+v", s.Integrity)
	}
}

func TestSessionArchiveRejectsUnsafeNamesTypesAndPrivateFiles(t *testing.T) {
	base := sessionArchiveMembers(t, sessionArchivePayload(t, nil))
	for _, tc := range []struct {
		name   string
		member sessionArchiveMember
	}{
		{"traversal", sessionArchiveMember{name: "../outside.json", data: []byte("outside"), mode: 0600}},
		{"absolute", sessionArchiveMember{name: "/outside.json", data: []byte("outside"), mode: 0600}},
		{"windows drive", sessionArchiveMember{name: "C:/outside.json", data: []byte("outside"), mode: 0600}},
		{"backslash", sessionArchiveMember{name: `scenario-runs\outside.json`, mode: 0600}},
		{"directory", sessionArchiveMember{name: "scenario-runs/", mode: os.ModeDir | 0700}},
		{"symlink", sessionArchiveMember{name: "linked.json", data: []byte("outside"), mode: os.ModeSymlink | 0600}},
		{"reparse", sessionArchiveMember{name: "reparse.json", mode: 0600, attrs: 0x400}},
		{"encrypted", sessionArchiveMember{name: "encrypted.json", mode: 0600, flags: 1}},
		{"duplicate", base[0]},
		{"case alias", sessionArchiveMember{name: strings.ToUpper(base[0].name), data: base[0].data, mode: 0600}},
		{"private key", sessionArchiveMember{name: "scenario-runs/20261020T020000Z-archive/receiver.private.json", data: []byte("synthetic private marker"), mode: 0600}},
		{"secret file", sessionArchiveMember{name: "scenario-runs/20261020T020000Z-archive/transfer-secret.txt", data: []byte("public-test-marker"), mode: 0600}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			members := append(append([]sessionArchiveMember{}, base...), tc.member)
			filename, _ := sessionWriteArchive(t, members)
			if archive, err := OpenSessionArchive(filename); err == nil {
				archive.Close()
				t.Fatal("unsafe ZIP accepted")
			}
		})
	}
}

func TestSessionArchiveRejectsMismatchedInventoryAndManifest(t *testing.T) {
	for _, change := range []string{"payload digest", "manifest digest", "inventory bytes", "inventory duplicate", "inventory missing", "extra member"} {
		t.Run(change, func(t *testing.T) {
			members := sessionArchiveMembers(t, sessionArchivePayload(t, nil))
			for i := range members {
				switch {
				case change == "payload digest" && strings.HasSuffix(members[i].name, "/events.jsonl"):
					members[i].data = append([]byte{}, members[i].data...)
					index := bytes.Index(members[i].data, []byte("lease_timeout"))
					if index < 0 {
						t.Fatal("expected reason absent")
					}
					members[i].data[index] = 'x'
				case change == "manifest digest" && members[i].name == "SHA256SUMS":
					members[i].data = append([]byte{}, members[i].data...)
					members[i].data[0] = 'z'
				case strings.HasPrefix(change, "inventory ") && members[i].name == "session-export.json":
					var inventory sessionExportInventory
					if err := json.Unmarshal(members[i].data, &inventory); err != nil {
						t.Fatal(err)
					}
					switch change {
					case "inventory bytes":
						inventory.Files[0].Bytes++
					case "inventory duplicate":
						inventory.Files = append(inventory.Files, inventory.Files[0])
					case "inventory missing":
						inventory.Files = inventory.Files[1:]
					}
					members[i].data, _ = json.Marshal(inventory)
				}
			}
			if strings.HasPrefix(change, "inventory ") {
				sessionArchiveRefreshSums(members)
			}
			if change == "extra member" {
				members = append(members, sessionArchiveMember{name: "unexpected.txt", data: []byte("public"), mode: 0600})
			}
			filename, _ := sessionWriteArchive(t, members)
			if archive, err := OpenSessionArchive(filename); err == nil {
				archive.Close()
				t.Fatal("mismatched ZIP accepted")
			}
		})
	}
}

func TestSessionArchiveRejectsInventorySchemaAliasesAndInvalidUTC(t *testing.T) {
	for _, change := range []string{"schema case alias", "file path case alias", "nonUTC", "invalid timestamp", "duplicate schema"} {
		t.Run(change, func(t *testing.T) {
			members := sessionArchiveMembers(t, sessionArchivePayload(t, nil))
			for i := range members {
				if members[i].name != "session-export.json" {
					continue
				}
				switch change {
				case "schema case alias":
					members[i].data = bytes.Replace(members[i].data, []byte(`"schema":`), []byte(`"Schema":`), 1)
				case "file path case alias":
					members[i].data = bytes.Replace(members[i].data, []byte(`"path":`), []byte(`"Path":`), 1)
				case "nonUTC":
					members[i].data = bytes.Replace(members[i].data, []byte(`2026-10-20T02:00:00Z`), []byte(`2026-10-20T10:00:00+08:00`), 1)
				case "invalid timestamp":
					members[i].data = bytes.Replace(members[i].data, []byte(`2026-10-20T02:00:00Z`), []byte(`yesterday`), 1)
				case "duplicate schema":
					members[i].data = bytes.Replace(members[i].data, []byte(`"schema":"capstone-session-export-v1"`), []byte(`"schema":"capstone-session-export-v1","schema":"capstone-session-export-v1"`), 1)
				}
			}
			sessionArchiveRefreshSums(members)
			filename, _ := sessionWriteArchive(t, members)
			if archive, err := OpenSessionArchive(filename); err == nil {
				archive.Close()
				t.Fatal("noncanonical inventory accepted")
			}
		})
	}
}

func TestSessionArchiveRejectsListedNonPublicFiles(t *testing.T) {
	for _, name := range []string{"receiver.private.json", "transfer-secret.txt", "receiver-keyring.json", "receiver.pid.json", "transferctl"} {
		t.Run(name, func(t *testing.T) {
			payload := sessionArchivePayload(t, nil)
			payload["scenario-runs/20261020T020000Z-archive/"+name] = []byte("synthetic local test marker")
			filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
			if archive, err := OpenSessionArchive(filename); err == nil {
				archive.Close()
				t.Fatal("listed nonpublic member accepted")
			}
		})
	}
}

func TestSessionArchiveRejectsPrivateContentInsideWhitelistedJSON(t *testing.T) {
	for _, key := range []string{"private_key", "Transfer-Secret", "password", "auth_key", "signing_key", "data_key", "receiver_keyring", "capability"} {
		t.Run(key, func(t *testing.T) {
			payload := sessionArchivePayload(t, nil)
			data, err := json.Marshal(map[string]any{"hosts": []any{map[string]any{"id": "r1", "os": "linux"}}, "nested": map[string]any{key: "synthetic-test-marker"}})
			if err != nil {
				t.Fatal(err)
			}
			payload["scenario-records/20261020T020000Z-archive.hosts.json"] = data
			filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
			if archive, err := OpenSessionArchive(filename); err == nil {
				archive.Close()
				t.Fatal("private field in a whitelisted JSON file accepted")
			}
		})
	}
	t.Run("event metrics", func(t *testing.T) {
		payload := sessionArchivePayload(t, nil)
		events := sessionTestEvents()
		events[0].Metrics["nested"] = map[string]any{"Private-Key": "synthetic-test-marker"}
		payload["scenario-runs/20261020T020000Z-archive/events.jsonl"] = bytes.Join(sessionEncodeEvents(t, events, nil), nil)
		filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
		if archive, err := OpenSessionArchive(filename); err == nil {
			archive.Close()
			t.Fatal("private field inside signed event metrics accepted")
		}
	})
	for _, document := range []string{
		`{"capabilities":"credential-like"}`,
		`{"capabilities":["not a public identifier"]}`,
		`{"message":"` + "PRIVATE" + ` KEY-----"}`,
		`{"message":"dev-` + `secret"}`,
	} {
		if err := sessionArchivePublicJSON([]byte(document)); err == nil {
			t.Fatal("private material or credential-like capability accepted")
		}
	}
	public := []byte(`{"audit_mac":"public-authenticator","checkpoint_mac":"public-authenticator","agent_key_id":"a1-key","sender_key_id":"sender-key","receiver_key_id":"r1-key","capabilities":["upload","merkle.verify"]}`)
	before := append([]byte{}, public...)
	if err := sessionArchivePublicJSON(public); err != nil || !bytes.Equal(public, before) {
		t.Fatal("public MAC/ID/capability data was rejected or modified")
	}
}

func TestSessionArchiveRejectsCountAndByteLimits(t *testing.T) {
	t.Run("member count", func(t *testing.T) {
		members := sessionArchiveMembers(t, sessionArchivePayload(t, nil))
		for len(members) < 65 {
			members = append(members, sessionArchiveMember{name: fmt.Sprintf("member-%d.json", len(members)), mode: 0600})
		}
		filename, _ := sessionWriteArchive(t, members)
		if archive, err := OpenSessionArchive(filename); err == nil {
			archive.Close()
			t.Fatal("65 members accepted")
		}
	})
	t.Run("event limit", func(t *testing.T) {
		payload := sessionArchivePayload(t, nil)
		payload["scenario-runs/20261020T020000Z-archive/events.jsonl"] = make([]byte, maxReplayBytes+1)
		filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
		if archive, err := OpenSessionArchive(filename); err == nil {
			archive.Close()
			t.Fatal("event byte limit ignored")
		}
	})
	t.Run("metadata limit", func(t *testing.T) {
		payload := sessionArchivePayload(t, nil)
		payload["scenario-runs/20261020T020000Z-archive/manifest.public.json"] = make([]byte, (8<<20)+1)
		filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
		if archive, err := OpenSessionArchive(filename); err == nil {
			archive.Close()
			t.Fatal("metadata byte limit ignored")
		}
	})
	t.Run("total uncompressed limit", func(t *testing.T) {
		payload := sessionArchivePayload(t, nil)
		large := make([]byte, 8<<20)
		for i := 0; i < 13; i++ {
			payload[fmt.Sprintf("scenario-runs/20261020T020000Z-archive/coordinator-checkpoint.json.r%d", i)] = large
		}
		filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
		if archive, err := OpenSessionArchive(filename); err == nil {
			archive.Close()
			t.Fatal("total uncompressed limit ignored")
		}
	})
}

func sessionTestDirectoryLink(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		command := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", "mklink", "/J", link, target)
		if err := command.Run(); err != nil {
			t.Skip("local account cannot create a test junction")
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("local account cannot create a test directory symlink")
	}
}

func TestSessionArchiveRejectsLinkedInputAncestor(t *testing.T) {
	filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, sessionArchivePayload(t, nil)))
	link := filepath.Join(t.TempDir(), "linked-input")
	sessionTestDirectoryLink(t, filepath.Dir(filename), link)
	if archive, err := OpenSessionArchive(filepath.Join(link, filepath.Base(filename))); err == nil {
		archive.Close()
		t.Fatal("linked ZIP ancestor accepted")
	}
}

func TestSessionArchiveDoesNotResolveLinkedParentTraversal(t *testing.T) {
	_, original := sessionWriteArchive(t, sessionArchiveMembers(t, sessionArchivePayload(t, nil)))
	outside := t.TempDir()
	child := filepath.Join(outside, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "public-session.zip")
	if err := os.WriteFile(outsideFile, original, 0600); err != nil {
		t.Fatal(err)
	}
	trusted := t.TempDir()
	linked := filepath.Join(trusted, "linked")
	sessionTestDirectoryLink(t, child, linked)
	// Deliberately avoid filepath.Join here: it would erase the traversal before
	// the archive API receives it, hiding the difference in OS path resolution.
	input := linked + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "public-session.zip"
	if archive, err := OpenSessionArchive(input); err == nil {
		archive.Close()
		t.Fatal("linked parent traversal opened an outside ZIP")
	}
	after, err := os.ReadFile(outsideFile)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatal("outside file was modified")
	}
}

// Match the existing coordinator emitters: these are public snapshot digests,
// never keyring contents. The archive preserves the signed event bytes.
func TestSessionArchiveAcceptsPublicKeyringDigestEvents(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	for _, kind := range []string{"trusted_keyring_reload", "agent_revocation_enforced"} {
		t.Run(kind, func(t *testing.T) {
			event := sessionTestEvents()[0]
			event.Type = kind
			event.Metrics = map[string]any{"generation": 2, "keyring_digest": digest}
			if kind == "trusted_keyring_reload" {
				event.Status = "accepted"
				event.Reason = "atomic_snapshot_replaced"
				event.Metrics["kind"] = "agent-ed25519"
				event.Metrics["candidate_file_digest"] = digest
				event.Metrics["revoked_agents"] = []string{"a4"}
			} else {
				event.AgentID = "a4"
				event.Status = "revoked"
				event.Reason = "trusted_keyring_live_reload"
				event.Metrics["released_assignments"] = 1
			}
			events := sessionTestEvents()[:1]
			events[0] = event
			data := bytes.Join(sessionEncodeEvents(t, events, nil), nil)
			before := append([]byte{}, data...)
			if err := sessionPublicArtifact("scenario-runs/20261020T020000Z-archive/events.jsonl", data); err != nil {
				t.Fatal(err)
			}
			payload := sessionArchivePayload(t, nil)
			payload["scenario-runs/20261020T020000Z-archive/events.jsonl"] = data
			filename, _ := sessionWriteArchive(t, sessionArchiveMembers(t, payload))
			archive, err := OpenSessionArchive(filename)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			extracted, err := os.ReadFile(filepath.Join(archive.Options.ReplayDir, "events.jsonl"))
			if err != nil || !bytes.Equal(extracted, before) || !bytes.Equal(data, before) {
				t.Fatal("public keyring digest event was modified")
			}
		})
	}
}

func TestSessionArchiveKeyringDigestExceptionIsStrict(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	for _, key := range []string{"keyring_digest", "KeyringDigest", "keyring-digest"} {
		data, err := json.Marshal(map[string]any{key: digest})
		if err != nil || sessionArchivePublicJSON(data) != nil {
			t.Fatalf("normalized public digest rejected: %s", key)
		}
	}
	for name, value := range map[string]any{
		"empty": "", "short": digest[:63], "long": digest + "0",
		"uppercase": strings.ToUpper(digest), "nonhex": strings.Repeat("g", 64),
		"whitespace": digest + "\n", "null": nil, "number": 64,
		"boolean": true, "array": []any{digest}, "object": map[string]any{"digest": digest},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{"metrics": map[string]any{"keyring_digest": value}})
			if err != nil || sessionArchivePublicJSON(data) == nil {
				t.Fatal("invalid or non-string digest accepted")
			}
		})
	}
	for _, key := range []string{"keyring", "receiver_keyring", "keyring_digest_extra", "private_keyring_digest", "keyring_digests"} {
		data, err := json.Marshal(map[string]any{key: digest})
		if err != nil || sessionArchivePublicJSON(data) == nil {
			t.Fatalf("non-whitelisted keyring field accepted: %s", key)
		}
	}
}
