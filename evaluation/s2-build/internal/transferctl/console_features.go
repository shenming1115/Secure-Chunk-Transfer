package transferctl

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// These bridges accept only explicitly public backend DTOs. Runtime keys,
// executable paths and filesystem roots are captured in trusted CLI closures.
type ConsoleComparisonRequest struct {
	Scenario    string `json:"scenario"`
	Seed        int64  `json:"seed"`
	Repetitions int    `json:"repetitions"`
}
type ConsoleRollbackRequest struct {
	VersionID           string `json:"version_id"`
	ExpectedGeneration  uint64 `json:"expected_generation"`
	ExpectedCurrentHash string `json:"expected_current_hash"`
}
type ConsoleComparisons interface {
	Start(ConsoleComparisonRequest) (json.RawMessage, error)
	List() (json.RawMessage, error)
	Snapshot(string) (json.RawMessage, error)
	Cancel(string) error
	Export(string, string) ([]byte, error)
}
type ConsoleFeatures struct {
	Replay      *ReplayCatalog
	Comparisons ConsoleComparisons
	Preflight   func(context.Context) (json.RawMessage, error)
	History     func(context.Context, string) (json.RawMessage, error)
	Rollback    func(context.Context, string, ConsoleRollbackRequest) (json.RawMessage, error)
	Network     func(context.Context) (json.RawMessage, error)
}
type ConsoleFeatureError struct {
	Status int
	Code   string
}

func (e ConsoleFeatureError) Error() string { return e.Code }

func NewConsoleHandlerWithFeatures(source ConsoleSource, token []byte, host string, features ConsoleFeatures) (*ConsoleHandler, error) {
	h, err := NewConsoleHandler(source, token, host)
	if err == nil {
		h.features = features
	}
	return h, err
}
func (h *ConsoleHandler) featureAuth(w http.ResponseWriter, r *http.Request, mutation bool) bool {
	s, ok := h.session(r)
	if !ok {
		consoleError(w, 401, "Sign in required")
		return false
	}
	if mutation && !hmac.Equal([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) {
		consoleError(w, 403, "CSRF token required")
		return false
	}
	return true
}
func featureError(w http.ResponseWriter, err error) {
	var e ConsoleFeatureError
	if errors.As(err, &e) && (e.Status == 400 || e.Status == 404 || e.Status == 409 || e.Status == 503) {
		consoleError(w, e.Status, safeIdentifier(e.Code))
		return
	}
	consoleError(w, 503, "feature_operation_failed")
}
func opaqueID(id string) bool {
	if len(id) != 32 {
		return false
	}
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && id == strings.ToLower(id)
}
func (h *ConsoleHandler) serveFeature(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	known := path == "/api/features" || path == "/api/replays" || strings.HasPrefix(path, "/api/replays/") || path == "/api/preflight" || path == "/api/network" || path == "/api/comparisons" || strings.HasPrefix(path, "/api/comparisons/") || strings.HasPrefix(path, "/api/history/")
	if !known {
		return false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		consoleError(w, 405, "Method not allowed")
		return true
	}
	if !h.featureAuth(w, r, r.Method == http.MethodPost) {
		return true
	}
	switch {
	case path == "/api/features" && r.Method == http.MethodGet:
		consoleJSON(w, 200, map[string]bool{"replay": h.features.Replay != nil, "comparisons": h.features.Comparisons != nil, "preflight": h.features.Preflight != nil, "history": h.features.History != nil && h.features.Rollback != nil, "network": h.features.Network != nil})
	case path == "/api/replays" || strings.HasPrefix(path, "/api/replays/"):
		if r.Method != http.MethodGet {
			consoleError(w, 405, "Method not allowed")
			break
		}
		if h.features.Replay == nil {
			consoleError(w, 503, "replay_not_configured")
			break
		}
		if path == "/api/replays" {
			if r.URL.RawQuery != "" {
				consoleError(w, 400, "invalid_replay_query")
				break
			}
			consoleJSON(w, 200, h.features.Replay.List(r.Context()))
			break
		}
		id := strings.TrimPrefix(path, "/api/replays/")
		diagnosisOnly := strings.HasSuffix(id, "/diagnosis")
		if diagnosisOnly {
			id = strings.TrimSuffix(id, "/diagnosis")
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if !opaqueID(id) || err != nil || !replayQueryKeys(query) || diagnosisOnly && (query.Has("cursor") || query.Has("task") || query.Has("kind")) {
			consoleError(w, 400, "invalid_replay_query")
			break
		}
		cursor := 0
		if query.Has("cursor") {
			cursor, err = strconv.Atoi(query.Get("cursor"))
			if err != nil {
				consoleError(w, 400, "invalid_replay_cursor")
				break
			}
		}
		v, err := h.features.Replay.Page(r.Context(), id, ConsoleReplayQuery{Cursor: cursor, TaskID: query.Get("task"), Kind: query.Get("kind"), Digest: query.Get("digest")})
		if err != nil {
			featureError(w, err)
		} else if diagnosisOnly {
			consoleJSON(w, 200, v.Diagnosis)
		} else {
			consoleJSON(w, 200, v)
		}
	case path == "/api/preflight" && r.Method == http.MethodPost:
		if h.features.Preflight == nil {
			consoleError(w, 503, "preflight_not_configured")
			break
		}
		var empty struct{}
		if decodeConsole(r, &empty) != nil {
			consoleError(w, 400, "Invalid preflight request")
			break
		}
		h.featureMu.Lock()
		busy := h.preflightBusy
		if !busy {
			h.preflightBusy = true
		}
		h.featureMu.Unlock()
		if busy {
			consoleError(w, 409, "preflight_already_running")
			break
		}
		defer func() { h.featureMu.Lock(); h.preflightBusy = false; h.featureMu.Unlock() }()
		v, e := h.features.Preflight(r.Context())
		if e != nil {
			featureError(w, e)
		} else {
			consoleJSON(w, 200, v)
		}
	case path == "/api/network" && r.Method == http.MethodGet:
		if h.features.Network == nil {
			consoleError(w, 503, "network_not_configured")
			break
		}
		v, e := h.features.Network(r.Context())
		if e != nil {
			featureError(w, e)
		} else {
			consoleJSON(w, 200, v)
		}
	case path == "/api/comparisons":
		if h.features.Comparisons == nil {
			consoleError(w, 503, "comparisons_not_configured")
			break
		}
		if r.Method == http.MethodGet {
			v, e := h.features.Comparisons.List()
			if e != nil {
				featureError(w, e)
			} else {
				consoleJSON(w, 200, v)
			}
			break
		}
		var req ConsoleComparisonRequest
		if decodeConsole(r, &req) != nil || (req.Scenario != "normal" && req.Scenario != "slow-honest" && req.Scenario != "malicious") || req.Repetitions < 1 || req.Repetitions > 3 || req.Seed < 1 || req.Seed > 1<<53-4 {
			consoleError(w, 400, "Invalid comparison request")
			break
		}
		v, e := h.features.Comparisons.Start(req)
		if e != nil {
			featureError(w, e)
		} else {
			consoleJSON(w, 202, v)
		}
	case strings.HasPrefix(path, "/api/comparisons/"):
		if h.features.Comparisons == nil {
			consoleError(w, 503, "comparisons_not_configured")
			break
		}
		parts := strings.Split(strings.TrimPrefix(path, "/api/comparisons/"), "/")
		if !opaqueID(parts[0]) || len(parts) > 2 {
			consoleError(w, 400, "Invalid job ID")
			break
		}
		id := parts[0]
		if len(parts) == 1 && r.Method == http.MethodGet {
			v, e := h.features.Comparisons.Snapshot(id)
			if e != nil {
				featureError(w, e)
			} else {
				consoleJSON(w, 200, v)
			}
			break
		}
		if len(parts) == 2 && parts[1] == "cancel" && r.Method == http.MethodPost {
			var req struct{}
			if decodeConsole(r, &req) != nil {
				consoleError(w, 400, "Invalid cancellation request")
				break
			}
			if e := h.features.Comparisons.Cancel(id); e != nil {
				featureError(w, e)
			} else {
				consoleJSON(w, 200, map[string]bool{"accepted": true})
			}
			break
		}
		if len(parts) == 2 && parts[1] == "report" && r.Method == http.MethodGet {
			format := r.URL.Query().Get("format")
			if format != "json" && format != "csv" && format != "md" {
				consoleError(w, 400, "Invalid report format")
				break
			}
			data, e := h.features.Comparisons.Export(id, format)
			if e != nil {
				featureError(w, e)
				break
			}
			w.Header().Set("Content-Disposition", "attachment; filename=\"comparison-"+id+"."+format+"\"")
			w.Header().Set("Content-Type", map[string]string{"json": "application/json; charset=utf-8", "csv": "text/csv; charset=utf-8", "md": "text/markdown; charset=utf-8"}[format])
			w.WriteHeader(200)
			_, _ = w.Write(data)
			break
		}
		consoleError(w, 405, "Method not allowed")
	case strings.HasPrefix(path, "/api/history/"):
		parts := strings.Split(strings.TrimPrefix(path, "/api/history/"), "/")
		if len(parts) > 2 || !knownConsoleTask(h.source.Snapshot(), parts[0]) {
			consoleError(w, 404, "Unknown task")
			break
		}
		if h.features.History == nil || h.features.Rollback == nil {
			consoleError(w, 503, "history_not_configured")
			break
		}
		if len(parts) == 1 && r.Method == http.MethodGet {
			v, e := h.features.History(r.Context(), parts[0])
			if e != nil {
				featureError(w, e)
			} else {
				consoleJSON(w, 200, v)
			}
			break
		}
		if len(parts) == 2 && parts[1] == "rollback" && r.Method == http.MethodPost {
			var req ConsoleRollbackRequest
			if decodeConsole(r, &req) != nil || !opaqueID(req.VersionID) || req.ExpectedGeneration == 0 || len(req.ExpectedCurrentHash) != 64 {
				consoleError(w, 400, "Invalid rollback request")
				break
			}
			if _, e := hex.DecodeString(req.ExpectedCurrentHash); e != nil {
				consoleError(w, 400, "Invalid current hash")
				break
			}
			v, e := h.features.Rollback(r.Context(), parts[0], req)
			if e != nil {
				featureError(w, e)
			} else {
				consoleJSON(w, 200, v)
			}
			break
		}
		consoleError(w, 405, "Method not allowed")
	default:
		consoleError(w, 405, "Method not allowed")
	}
	return true
}
func knownConsoleTask(s ConsoleStatus, id string) bool {
	for _, f := range s.Files {
		if f.TaskID == id {
			return true
		}
	}
	return false
}
