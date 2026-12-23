package main

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/transferctl"
	"github.com/capstone/secure-transfer/internal/versionstore"
	"net/http"
	"time"
)

type consoleVersion struct {
	ID           string    `json:"id"`
	Generation   uint64    `json:"generation"`
	FileVersion  string    `json:"file_version"`
	Hash         string    `json:"hash"`
	Size         int64     `json:"size"`
	SourceKind   string    `json:"source_kind"`
	RestoredFrom string    `json:"restored_from,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	Current      bool      `json:"current"`
	Expired      bool      `json:"expired"`
}

func publicVersion(v versionstore.Version) consoleVersion {
	return consoleVersion{v.ID, v.Generation, v.FileVersion, v.Hash, v.Size, v.SourceKind, v.RestoredFrom, v.CreatedAt, v.ExpiresAt, v.Current, v.Expired}
}
func historyFeatureError(err error) error {
	if err == nil {
		return nil
	}
	var e *batch.HistoryError
	if errors.As(err, &e) {
		status := 503
		switch e.Code {
		case "busy", "conflict", "pending-recovery", "capacity-exceeded":
			status = 409
		case "expired", "not-found":
			status = 404
		}
		return transferctl.ConsoleFeatureError{Status: status, Code: "history_" + e.Code}
	}
	return transferctl.ConsoleFeatureError{Status: 503, Code: "history_authentication_or_connection_failed"}
}
func connectConsoleHistory(f *transferctl.ConsoleFeatures, o consoleFeatureOptions, p *batch.Plan, httpClient *http.Client) error {
	key, e := configutil.LoadSecret("", o.HistoryManagementKeyFile, "")
	if e != nil {
		return e
	}
	if hmac.Equal(key, o.Secret) {
		return errors.New("history management credential must be independent from the transfer secret")
	}
	id := o.HistoryReceiverID
	if p.Security != nil {
		if id != "" && id != p.Security.ReceiverID {
			return errors.New("history Receiver ID differs from the signed plan")
		}
		id = p.Security.ReceiverID
	}
	if id == "" {
		return errors.New("legacy console history requires --history-receiver-id")
	}
	client, e := batch.NewHistoryClient(o.ReceiverURL, id, key, httpClient)
	if e != nil {
		return e
	}
	byTask := make(map[string]batch.Entry, len(p.Entries))
	for _, entry := range p.Entries {
		byTask[entry.TaskID] = entry
	}
	f.History = func(ctx context.Context, task string) (json.RawMessage, error) {
		entry, ok := byTask[task]
		if !ok {
			return nil, transferctl.ConsoleFeatureError{Status: 404, Code: "history_task_not_found"}
		}
		versions, e := client.List(ctx, p, entry)
		if e != nil {
			return nil, historyFeatureError(e)
		}
		out := make([]consoleVersion, 0, len(versions))
		for _, v := range versions {
			out = append(out, publicVersion(v))
		}
		return raw(out, nil)
	}
	f.Rollback = func(ctx context.Context, task string, r transferctl.ConsoleRollbackRequest) (json.RawMessage, error) {
		entry, ok := byTask[task]
		if !ok {
			return nil, transferctl.ConsoleFeatureError{Status: 404, Code: "history_task_not_found"}
		}
		v, e := client.Rollback(ctx, p, entry, versionstore.RollbackRequest{RelativePath: entry.RelativePath, VersionID: r.VersionID, ExpectedGeneration: r.ExpectedGeneration, ExpectedCurrentHash: r.ExpectedCurrentHash})
		return raw(publicVersion(v), historyFeatureError(e))
	}
	return nil
}
