package versionstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/capstone/secure-transfer/internal/storageutil"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ManagementRequest binds independent Receiver authorization to the exact
// operation and CAS input. This key is never the shared transfer secret.
type ManagementRequest struct {
	Action     string          `json:"action"`
	RootID     string          `json:"root_id"`
	ReceiverID string          `json:"receiver_id"`
	Request    RollbackRequest `json:"request"`
	Scope      ManagementScope `json:"scope"`
	Nonce      string          `json:"nonce"`
	IssuedAt   time.Time       `json:"issued_at"`
	Signature  string          `json:"signature"`
}

// ManagementScope is signed routing context for a batch-backed authority.
// The independent history index persists across batches, but an old console
// cannot use that shared repository identity to act on a new batch endpoint.
type ManagementScope struct {
	BatchID        string `json:"batch_id"`
	PlanDigest     string `json:"plan_digest"`
	TaskID         string `json:"task_id"`
	FileID         string `json:"file_id"`
	FileVersion    string `json:"file_version"`
	SessionID      string `json:"session_id"`
	ManifestDigest string `json:"manifest_digest"`
	RelativePath   string `json:"relative_path"`
}

type managementReplay struct {
	mu sync.Mutex
}

func SignManagement(key []byte, r ManagementRequest) string {
	r.Signature = ""
	data, _ := json.Marshal(r)
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("secure-transfer/history-management/v1\x00"))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// Authorize consumes a fresh signed request. Callers must additionally route
// action and path from this authenticated object, never from another HTTP field.
// A bounded authenticated nonce journal rejects replay across process restarts,
// including reads and unsuccessful rollback requests. Durable generation CAS
// independently protects the publication itself.
func (s *Store) Authorize(r ManagementRequest, now time.Time) error {
	if r.Action != "list" && r.Action != "rollback" && r.Action != "info" {
		return ErrUnauthorized
	}
	if (r.RootID != s.rootID && !(r.Action == "info" && r.RootID == "")) || r.ReceiverID != s.o.ReceiverID || r.Nonce == "" || len(r.Nonce) != 64 || r.IssuedAt.IsZero() || now.Sub(r.IssuedAt) > 2*time.Minute || r.IssuedAt.Sub(now) > 30*time.Second {
		return ErrUnauthorized
	}
	nonce, err := hex.DecodeString(r.Nonce)
	if err != nil || len(nonce) != 32 || r.Nonce != hex.EncodeToString(nonce) {
		return ErrUnauthorized
	}
	if r.Action != "info" {
		if _, err = s.target(r.Request.RelativePath); err != nil {
			return ErrUnauthorized
		}
	}
	got, err := hex.DecodeString(r.Signature)
	if err != nil {
		return ErrUnauthorized
	}
	expected, _ := hex.DecodeString(SignManagement(s.o.Secret, r))
	if !hmac.Equal(got, expected) {
		return ErrUnauthorized
	}
	s.replay.mu.Lock()
	defer s.replay.mu.Unlock()
	l, err := s.lock()
	if err != nil {
		return err
	}
	defer l.Close()
	journal := managementJournal{Version: 1, RootID: s.rootID, ReceiverID: s.o.ReceiverID, Seen: map[string]time.Time{}}
	path := filepath.Join(s.o.Directory, "management-nonces.json")
	if err = storageutil.CheckTrustedPath(path); err != nil {
		return err
	}
	data, err := readMetadata(path)
	if err == nil {
		if json.Unmarshal(data, &journal) != nil {
			return ErrCorrupt
		}
		signature := journal.MAC
		journal.MAC = ""
		if journal.Version != 1 || journal.RootID != s.rootID || journal.ReceiverID != s.o.ReceiverID || !s.equalMAC("management-replay", journal, signature) {
			return ErrCorrupt
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if journal.Seen == nil {
		journal.Seen = map[string]time.Time{}
	}
	for n, expiry := range journal.Seen {
		if !now.Before(expiry) {
			delete(journal.Seen, n)
		}
	}
	if _, used := journal.Seen[r.Nonce]; used {
		return ErrUnauthorized
	}
	if len(journal.Seen) >= 10000 {
		return ErrUnauthorized
	}
	journal.Seen[r.Nonce] = now.Add(3 * time.Minute)
	if err = s.checkQuota(indexReserve); err != nil {
		return err
	}
	if err = s.o.SpaceCheck(s.o.Directory, indexReserve); err != nil {
		return err
	}
	journal.MAC = s.mac("management-replay", journal)
	return s.o.Persist(path, ".history-auth-*", journal)
}

type managementJournal struct {
	Version    int                  `json:"version"`
	RootID     string               `json:"root_id"`
	ReceiverID string               `json:"receiver_id"`
	Seen       map[string]time.Time `json:"seen"`
	MAC        string               `json:"mac"`
}

// ManagementResponse authenticates the fresh request nonce and complete public
// result. It is independent of transfer/batch completion credentials.
type ManagementResponse struct {
	Version    int             `json:"version"`
	RootID     string          `json:"root_id"`
	ReceiverID string          `json:"receiver_id"`
	Action     string          `json:"action"`
	Nonce      string          `json:"nonce"`
	Scope      ManagementScope `json:"scope"`
	IssuedAt   time.Time       `json:"issued_at"`
	Versions   []Version       `json:"versions,omitempty"`
	Current    *Version        `json:"current,omitempty"`
	ErrorCode  string          `json:"error_code,omitempty"`
	Signature  string          `json:"signature"`
}

func SignManagementResponse(key []byte, r ManagementResponse) string {
	r.Signature = ""
	data, _ := json.Marshal(r)
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("secure-transfer/history-management-response/v1\x00"))
	_, _ = h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *Store) Response(request ManagementRequest, versions []Version, current *Version, errorCode string) ManagementResponse {
	r := ManagementResponse{Version: 1, RootID: s.rootID, ReceiverID: s.o.ReceiverID, Action: request.Action, Nonce: request.Nonce, Scope: request.Scope, IssuedAt: time.Now().UTC(), Versions: versions, Current: current, ErrorCode: errorCode}
	r.Signature = SignManagementResponse(s.o.Secret, r)
	return r
}
func VerifyManagementResponse(key []byte, request ManagementRequest, r ManagementResponse, now time.Time) error {
	if len(key) < 32 || r.Version != 1 || r.ReceiverID != request.ReceiverID || r.Action != request.Action || r.Nonce != request.Nonce || r.Scope != request.Scope || r.RootID == "" || (request.RootID != "" && r.RootID != request.RootID) || r.IssuedAt.Before(request.IssuedAt.Add(-30*time.Second)) || now.Sub(r.IssuedAt) > 2*time.Minute || r.IssuedAt.Sub(now) > 30*time.Second {
		return ErrUnauthorized
	}
	mac, e := hex.DecodeString(r.Signature)
	if e != nil {
		return ErrUnauthorized
	}
	expected, _ := hex.DecodeString(SignManagementResponse(key, r))
	if !hmac.Equal(mac, expected) {
		return ErrUnauthorized
	}
	for _, version := range r.Versions {
		if version.RootID != r.RootID || version.ReceiverID != r.ReceiverID || version.RelativePath != request.Scope.RelativePath && request.Scope.RelativePath != "" || !verifyPublicVersion(key, version) {
			return ErrUnauthorized
		}
	}
	if version := r.Current; version != nil {
		if version.RootID != r.RootID || version.ReceiverID != r.ReceiverID || version.RelativePath != request.Scope.RelativePath && request.Scope.RelativePath != "" || !verifyPublicVersion(key, *version) {
			return ErrUnauthorized
		}
	}
	return nil
}

func verifyPublicVersion(key []byte, v Version) bool {
	if !validID(v.ID) || !validHash(v.Hash) || v.Size < 0 || v.Generation == 0 {
		return false
	}
	mac, err := hex.DecodeString(v.MAC)
	if err != nil {
		return false
	}
	v.MAC = ""
	v.Current = false
	v.Expired = false
	data, _ := json.Marshal(v)
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte("secure-transfer/history/v1/version\x00"))
	_, _ = h.Write(data)
	return hmac.Equal(mac, h.Sum(nil))
}

// NewManagementRequest is for a trusted local CLI/backend holding the explicit
// Receiver history key. The browser receives neither this key nor private paths.
func NewManagementRequest(key []byte, action, rootID, receiverID string, r RollbackRequest) (ManagementRequest, error) {
	id, err := newID()
	if err != nil {
		return ManagementRequest{}, err
	}
	second, err := newID()
	if err != nil {
		return ManagementRequest{}, err
	}
	request := ManagementRequest{Action: action, RootID: rootID, ReceiverID: receiverID, Request: r, Nonce: id + second, IssuedAt: time.Now().UTC()}
	request.Signature = SignManagement(key, request)
	return request, nil
}
