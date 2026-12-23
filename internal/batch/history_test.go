package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/capstone/secure-transfer/internal/storageutil"
	"github.com/capstone/secure-transfer/internal/versionstore"
)

func historyBatchFixture(t *testing.T) (fixture, *versionstore.Store, []byte) {
	t.Helper()
	f := newFixture(t, map[string]string{"a": "first signed plan content"})
	if err := os.Mkdir(f.dest, 0700); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{71}, 48)
	h, err := versionstore.Open(versionstore.Options{Directory: filepath.Join(f.root, "private-history"), Root: f.dest, ReceiverID: "receiver-history", Secret: key, ResolvePath: SafeJoin})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dest, "a"), []byte("initial local bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	historyPublishEntry(t, h, f, f.plan, f.plan.Entries[0])
	return f, h, key
}

func historyPublishEntry(t *testing.T, h *versionstore.Store, f fixture, p *Plan, e Entry) {
	t.Helper()
	m, err := LoadFile(f.state, e, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(f.source, e.RelativePath))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.dest, e.RelativePath)
	stage := target + ".test-history-partial"
	if err := os.WriteFile(stage, data, 0600); err != nil {
		t.Fatal(err)
	}
	lease, err := storageutil.AcquireWriterLock(target)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	_, err = h.Publish(context.Background(), e.RelativePath, stage, versionstore.Metadata{FileID: e.FileID, FileVersion: m.FileVersion, ManifestDigest: e.ManifestDigest, SessionID: e.SessionID, Hash: e.FinalHash, Size: e.Size}, lease)
	if err != nil {
		t.Fatal(err)
	}
}

func TestHistoryRemoteIndependentAuthorizationRollbackAndErrors(t *testing.T) {
	f, h, key := historyBatchFixture(t)
	server := httptest.NewServer(NewHistoryHandler(f.plan, h))
	defer server.Close()
	client, err := NewHistoryClient(server.URL, h.ReceiverID(), key, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	e := f.plan.Entries[0]
	versions, err := client.List(context.Background(), f.plan, e)
	if err != nil || len(versions) != 2 {
		t.Fatalf("authenticated remote history: %+v %v", versions, err)
	}
	wrong, err := NewHistoryClient(server.URL, h.ReceiverID(), bytes.Repeat([]byte{9}, 48), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.List(context.Background(), f.plan, e); !errors.Is(err, versionstore.ErrUnauthorized) {
		t.Fatalf("wrong/transfer key authorized history: %v", err)
	}
	r := versionstore.RollbackRequest{VersionID: versions[0].ID, ExpectedGeneration: versions[1].Generation, ExpectedCurrentHash: versions[1].Hash}
	lease, err := storageutil.AcquireWriterLock(filepath.Join(f.dest, e.RelativePath))
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Rollback(context.Background(), f.plan, e, r)
	var public *HistoryError
	if !errors.As(err, &public) || public.Code != "busy" {
		t.Fatalf("live writer not rejected by signed operation response: %v", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	v, err := client.Rollback(context.Background(), f.plan, e, r)
	if err != nil || v.SourceKind != "rollback" || v.RestoredFrom != r.VersionID || v.Generation <= r.ExpectedGeneration {
		t.Fatalf("remote rollback: %+v %v", v, err)
	}
	data, _ := os.ReadFile(filepath.Join(f.dest, "a"))
	if string(data) != "initial local bytes" {
		t.Fatal("rollback did not publish actual verified history")
	}
	_, err = client.Rollback(context.Background(), f.plan, e, r)
	if !errors.As(err, &public) || public.Code != "conflict" {
		t.Fatalf("stale CAS falsely succeeded: %v", err)
	}
	serverDisabled := httptest.NewServer(NewHistoryHandler(f.plan, nil))
	defer serverDisabled.Close()
	disabled, _ := NewHistoryClient(serverDisabled.URL, h.ReceiverID(), key, serverDisabled.Client())
	_, err = disabled.List(context.Background(), f.plan, e)
	if !errors.As(err, &public) || public.Code != "feature-disabled" {
		t.Fatalf("disabled history falsely usable: %v", err)
	}
}

func TestHistoryRemoteRejectsOldBatchSamePathFreshNonceAndEntrySubstitution(t *testing.T) {
	f, h, key := historyBatchFixture(t)
	oldPlan := f.plan
	if err := os.WriteFile(filepath.Join(f.source, "a"), []byte("second generation signed plan"), 0600); err != nil {
		t.Fatal(err)
	}
	f.state = filepath.Join(f.root, "state-second")
	p, err := Prepare(context.Background(), PrepareOptions{SourceRoot: f.source, StateRoot: f.state, ChunkSize: 4, MaxInFlight: 1}, f.secret)
	if err != nil {
		t.Fatal(err)
	}
	historyPublishEntry(t, h, f, p, p.Entries[0])
	server := httptest.NewServer(NewHistoryHandler(p, h))
	defer server.Close()
	client, _ := NewHistoryClient(server.URL, h.ReceiverID(), key, server.Client())
	if _, err := client.List(context.Background(), oldPlan, oldPlan.Entries[0]); !errors.Is(err, versionstore.ErrUnauthorized) {
		t.Fatalf("old batch gained new same-path authority: %v", err)
	}
	versions, err := client.List(context.Background(), p, p.Entries[0])
	if err != nil {
		t.Fatal(err)
	}
	current := versions[len(versions)-1]
	r := versionstore.RollbackRequest{RelativePath: "a", VersionID: versions[0].ID, ExpectedGeneration: current.Generation, ExpectedCurrentHash: current.Hash}
	for _, scope := range []versionstore.ManagementScope{historyScope(oldPlan, oldPlan.Entries[0]), func() versionstore.ManagementScope {
		s := historyScope(p, p.Entries[0])
		s.SessionID = oldPlan.Entries[0].SessionID
		return s
	}(), func() versionstore.ManagementScope {
		s := historyScope(p, p.Entries[0])
		s.TaskID = "foreign-task"
		return s
	}()} {
		request, err := versionstore.NewManagementRequest(key, "rollback", h.RootID(), h.ReceiverID(), r)
		if err != nil {
			t.Fatal(err)
		}
		request.Scope = scope
		request.Signature = versionstore.SignManagement(key, request)
		encoded, _ := json.Marshal(request)
		response, err := server.Client().Post(server.URL, "application/json", bytes.NewReader(encoded))
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("new nonce with obsolete batch/entry accepted: %d", response.StatusCode)
		}
	}
	data, _ := os.ReadFile(filepath.Join(f.dest, "a"))
	if string(data) != "second generation signed plan" {
		t.Fatal("rejected old console changed current target")
	}
}

func TestHistoryRemoteRejectsSignedResponseScopeAndVersionSubstitution(t *testing.T) {
	f, h, key := historyBatchFixture(t)
	for _, mutation := range []string{"scope", "path", "version-mac"} {
		t.Run(mutation, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request versionstore.ManagementRequest
				if json.NewDecoder(r.Body).Decode(&request) != nil {
					t.Error("request decode")
					return
				}
				if err := h.Authorize(request, time.Now().UTC()); err != nil {
					t.Error(err)
					return
				}
				var versions []versionstore.Version
				if request.Action == "list" {
					var err error
					versions, err = h.List("a")
					if err != nil {
						t.Error(err)
						return
					}
				}
				response := h.Response(request, versions, nil, "")
				if request.Action == "list" {
					switch mutation {
					case "scope":
						response.Scope.BatchID = "foreign-batch"
					case "path":
						response.Versions[0].RelativePath = "other"
					case "version-mac":
						response.Versions[0].MAC = "bad"
					}
					// A signed outer response cannot legitimize a wrong scope or
					// historical record copied from another path/root.
					response.Signature = versionstore.SignManagementResponse(key, response)
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			client, _ := NewHistoryClient(server.URL, h.ReceiverID(), key, server.Client())
			if _, err := client.List(context.Background(), f.plan, f.plan.Entries[0]); !errors.Is(err, versionstore.ErrUnauthorized) {
				t.Fatalf("authenticated response substitution accepted: %v", err)
			}
		})
	}
	// HTTP 200 without an independently valid fresh proof is never success.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"version":1}`) }))
	defer server.Close()
	client, _ := NewHistoryClient(server.URL, h.ReceiverID(), key, server.Client())
	if _, err := client.List(context.Background(), f.plan, f.plan.Entries[0]); !errors.Is(err, versionstore.ErrUnauthorized) {
		t.Fatalf("HTTP200-only history accepted: %v", err)
	}
}
