package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/capstone/secure-transfer/internal/versionstore"
)

const HistoryManagementPath = "/batch/history"

// HistoryError exposes a bounded public reason, never a host path or secret.
type HistoryError struct{ Code string }

func (e *HistoryError) Error() string { return "version history: " + e.Code }
func historyErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, versionstore.ErrBusy):
		return "busy"
	case errors.Is(err, versionstore.ErrConflict):
		return "conflict"
	case errors.Is(err, versionstore.ErrPending):
		return "pending-recovery"
	case errors.Is(err, versionstore.ErrExpired):
		return "expired"
	case errors.Is(err, versionstore.ErrNotFound):
		return "not-found"
	case errors.Is(err, versionstore.ErrCorrupt):
		return "verification-failed"
	case errors.Is(err, versionstore.ErrCapacity):
		return "capacity-exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "operation-failed"
	}
}

// NewHistoryHandler is a Receiver management endpoint. Its independent key
// authorization is required even when HTTP/NATS transfer credentials are valid.
func NewHistoryHandler(p *Plan, h *versionstore.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if h == nil {
			w.WriteHeader(http.StatusNotImplemented)
			_ = json.NewEncoder(w).Encode(HistoryError{Code: "feature-disabled"})
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var request versionstore.ManagementRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var extra any
		if decoder.Decode(&extra) != io.EOF {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if p == nil || p.Security != nil && p.Security.ReceiverID != h.ReceiverID() || request.Scope.BatchID != p.BatchID || request.Scope.PlanDigest != p.Digest() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		known := false
		for _, entry := range p.Entries {
			if request.Scope == historyScope(p, entry) && (request.Action == "info" || request.Request.RelativePath == entry.RelativePath) {
				known = true
				break
			}
		}
		if !known {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if authorizationErr := h.Authorize(request, time.Now().UTC()); authorizationErr != nil {
			if errors.Is(authorizationErr, versionstore.ErrUnauthorized) {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(h.Response(request, nil, nil, historyErrorCode(authorizationErr)))
			}
			return
		}
		var versions []versionstore.Version
		var current *versionstore.Version
		var operationErr error
		switch request.Action {
		case "info":
		case "list":
			versions, operationErr = h.List(request.Request.RelativePath)
		case "rollback":
			v, e := h.Rollback(r.Context(), request.Request)
			operationErr = e
			if e == nil {
				current = &v
			}
		}
		response := h.Response(request, versions, current, historyErrorCode(operationErr))
		if operationErr != nil {
			w.WriteHeader(http.StatusConflict)
		}
		_ = json.NewEncoder(w).Encode(response)
	})
}

// HistoryClient remains in the trusted backend. Only public results, never Key,
// request signatures or Receiver filesystem configuration, reach browser DTOs.
type HistoryClient struct {
	receiverURL, receiverID string
	key                     []byte
	client                  *http.Client
	mu                      sync.Mutex
	rootID                  string
}

func NewHistoryClient(receiverURL, receiverID string, key []byte, client *http.Client) (*HistoryClient, error) {
	parsed, e := url.Parse(receiverURL)
	if e != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || receiverID == "" || len(key) < 32 {
		return nil, versionstore.ErrUnauthorized
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &HistoryClient{receiverURL: strings.TrimRight(receiverURL, "/"), receiverID: receiverID, key: append([]byte(nil), key...), client: client}, nil
}

func historyScope(p *Plan, e Entry) versionstore.ManagementScope {
	return versionstore.ManagementScope{BatchID: p.BatchID, PlanDigest: p.Digest(), TaskID: e.TaskID, FileID: e.FileID, FileVersion: e.FileVersion, SessionID: e.SessionID, ManifestDigest: e.ManifestDigest, RelativePath: e.RelativePath}
}

func (c *HistoryClient) exchange(ctx context.Context, action, rootID string, scope versionstore.ManagementScope, r versionstore.RollbackRequest) (versionstore.ManagementResponse, error) {
	request, e := versionstore.NewManagementRequest(c.key, action, rootID, c.receiverID, r)
	if e != nil {
		return versionstore.ManagementResponse{}, e
	}
	request.Scope = scope
	request.Signature = versionstore.SignManagement(c.key, request)
	payload, e := json.Marshal(request)
	if e != nil {
		return versionstore.ManagementResponse{}, e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, c.receiverURL+HistoryManagementPath, bytes.NewReader(payload))
	if e != nil {
		return versionstore.ManagementResponse{}, e
	}
	req.Header.Set("Content-Type", "application/json")
	response, e := c.client.Do(req)
	if e != nil {
		return versionstore.ManagementResponse{}, &HistoryError{Code: "unavailable"}
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotImplemented {
		return versionstore.ManagementResponse{}, &HistoryError{Code: "feature-disabled"}
	}
	var result versionstore.ManagementResponse
	decoder := json.NewDecoder(io.LimitReader(response.Body, 2<<20))
	if decoder.Decode(&result) != nil {
		return result, versionstore.ErrUnauthorized
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return result, versionstore.ErrUnauthorized
	}
	if e = versionstore.VerifyManagementResponse(c.key, request, result, time.Now().UTC()); e != nil {
		return result, e
	}
	if result.ErrorCode != "" {
		return result, &HistoryError{Code: result.ErrorCode}
	}
	if response.StatusCode != http.StatusOK {
		return result, versionstore.ErrUnauthorized
	}
	return result, nil
}
func (c *HistoryClient) root(ctx context.Context, p *Plan, e Entry) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rootID != "" {
		return c.rootID, nil
	}
	r, err := c.exchange(ctx, "info", "", historyScope(p, e), versionstore.RollbackRequest{})
	if err != nil {
		return "", err
	}
	c.rootID = r.RootID
	return c.rootID, nil
}
func (c *HistoryClient) scope(p *Plan, e Entry) error {
	if p == nil {
		return versionstore.ErrUnauthorized
	}
	if p.Security != nil && p.Security.ReceiverID != c.receiverID {
		return versionstore.ErrUnauthorized
	}
	for _, entry := range p.Entries {
		if entry.TaskID == e.TaskID && entry.RelativePath == e.RelativePath {
			return nil
		}
	}
	return versionstore.ErrUnauthorized
}
func (c *HistoryClient) List(ctx context.Context, p *Plan, e Entry) ([]versionstore.Version, error) {
	if err := c.scope(p, e); err != nil {
		return nil, err
	}
	root, err := c.root(ctx, p, e)
	if err != nil {
		return nil, err
	}
	response, err := c.exchange(ctx, "list", root, historyScope(p, e), versionstore.RollbackRequest{RelativePath: e.RelativePath})
	return response.Versions, err
}
func (c *HistoryClient) Rollback(ctx context.Context, p *Plan, e Entry, r versionstore.RollbackRequest) (versionstore.Version, error) {
	if err := c.scope(p, e); err != nil {
		return versionstore.Version{}, err
	}
	r.RelativePath = e.RelativePath
	root, err := c.root(ctx, p, e)
	if err != nil {
		return versionstore.Version{}, err
	}
	response, err := c.exchange(ctx, "rollback", root, historyScope(p, e), r)
	if err != nil {
		return versionstore.Version{}, err
	}
	if response.Current == nil || !response.Current.Current || response.Current.SourceKind != "rollback" || response.Current.RestoredFrom != r.VersionID || r.ExpectedGeneration == ^uint64(0) || response.Current.Generation != r.ExpectedGeneration+1 || response.Current.RelativePath != e.RelativePath {
		return versionstore.Version{}, versionstore.ErrUnauthorized
	}
	return *response.Current, nil
}
