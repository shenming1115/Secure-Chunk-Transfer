package transferctl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/capstone/secure-transfer/internal/storageutil"
)

// SessionFollower follows a local public scenario pointer. It changes only its
// evidence reader; the HTTP handler, sessions and CSRF state remain untouched.
type SessionFollower struct {
	mu     sync.Mutex
	base   string
	secret []byte
	id     string
	model  *SessionModel
	closed bool
	active atomic.Pointer[SessionModel]
}

type sessionFollowPointer struct {
	Schema     string `json:"schema"`
	ScenarioID string `json:"scenario_id"`
}

func sessionExistingPrivateDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("session_follow_private_directory_required")
	}
	// Existing directories are validated, never chmodded or silently adopted.
	if storageutil.EnsurePrivateDirectory(path) != nil {
		return errors.New("session_follow_private_directory_required")
	}
	return nil
}

func NewSessionFollower(base string, secret []byte) (*SessionFollower, error) {
	absolute, err := filepath.Abs(base)
	if err != nil || sessionExistingPrivateDirectory(absolute) != nil {
		return nil, errors.New("session_follow_private_base_required")
	}
	return &SessionFollower{base: absolute, secret: append([]byte(nil), secret...)}, nil
}

func (f *SessionFollower) Snapshot(ctx context.Context) (SessionSnapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return SessionSnapshot{}, errors.New("session_follow_closed")
	}
	if sessionExistingPrivateDirectory(f.base) != nil {
		return SessionSnapshot{}, errors.New("session_follow_private_base_required")
	}
	filename := filepath.Join(f.base, "session-view-current.json")
	data, err := sessionReadPublic(filename, 4096)
	if err != nil {
		if _, statErr := os.Lstat(filename); os.IsNotExist(statErr) && f.model == nil {
			mac := "not_provided"
			if len(f.secret) > 0 {
				mac = "unavailable"
			}
			return SessionSnapshot{Mode: "live", ObservedAt: time.Now().UTC(), Lanes: []SessionLane{}, Agents: []SessionAgent{}, Timeline: []SessionBucket{}, Events: []SessionEvent{}, Attempts: []SessionAttempt{}, Markers: []SessionEvent{}, Diagnostics: []SessionDiagnostic{}, DiagnosticRules: sessionDiagnosticRules(), Warnings: []string{"awaiting_local_scenario_selection"}, Integrity: SessionIntegrity{ChainStatus: "empty", MACStatus: mac}}, nil
		}
		return SessionSnapshot{}, errors.New("session_follow_pointer_unavailable")
	}
	var pointer sessionFollowPointer
	if sessionArchiveJSON(data, &pointer) != nil || pointer.Schema != "capstone-session-follow-v1" || !sessionPortableID.MatchString(pointer.ScenarioID) {
		return SessionSnapshot{}, errors.New("session_follow_pointer_invalid")
	}
	root := filepath.Join(f.base, "scenario-runs", pointer.ScenarioID)
	if sessionExistingPrivateDirectory(root) != nil {
		return SessionSnapshot{}, errors.New("session_follow_source_unavailable")
	}
	if pointer.ScenarioID != f.id {
		model, err := NewSessionModel(SessionOptions{EventsPath: filepath.Join(root, "events.jsonl"), CheckpointDir: root, ReceiptPath: filepath.Join(f.base, "scenario-records", pointer.ScenarioID+".receipt.json"), HostsPath: filepath.Join(f.base, "scenario-records", pointer.ScenarioID+".hosts.json"), Secret: f.secret})
		if err != nil {
			return SessionSnapshot{}, errors.New("session_follow_source_invalid")
		}
		if f.model != nil {
			f.model.Close()
		}
		f.id, f.model = pointer.ScenarioID, model
		f.active.Store(model)
	}
	return f.model.Snapshot(ctx)
}

func (f *SessionFollower) LoadingProgress() SessionLoadingStatus {
	if model := f.active.Load(); model != nil {
		return model.LoadingProgress()
	}
	return SessionLoadingStatus{Phase: "building_session_view", Percent: 85}
}

func (f *SessionFollower) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.model != nil {
		f.model.Close()
		f.model = nil
	}
	f.closed = true
	f.active.Store(nil)
	clear(f.secret)
}
