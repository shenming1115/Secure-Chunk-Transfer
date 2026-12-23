package main

import (
	"context"
	"crypto/hmac"
	"errors"
	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/configutil"
	"github.com/capstone/secure-transfer/internal/preflight"
	"github.com/capstone/secure-transfer/internal/versionstore"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

func preflightContext(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(parent, timeout)
	}
	return context.WithCancel(parent)
}

type historyCLIConfig struct {
	Directory, KeyFile, ReceiverID, TaskID, VersionID, ExpectedCurrentHash string
	MaxVersions                                                            int
	MaxBytes, MaxTotalBytes                                                int64
	TTL                                                                    time.Duration
	ExpectedGeneration                                                     uint64
}

func (c historyCLIConfig) key(transferSecret []byte) ([]byte, error) {
	if c.KeyFile == "" {
		return nil, errors.New("history requires an independent --history-key-file")
	}
	key, e := configutil.LoadSecret("", c.KeyFile, "")
	if e != nil {
		return nil, e
	}
	if len(key) < 32 {
		clear(key)
		return nil, errors.New("history key must contain at least 32 bytes")
	}
	if hmac.Equal(key, transferSecret) {
		clear(key)
		return nil, errors.New("history key must be independent of the batch transfer secret")
	}
	return key, nil
}
func (c historyCLIConfig) receiverID(p *batch.Plan) (string, error) {
	if p.Security != nil {
		id := p.Security.ReceiverID
		if c.ReceiverID != "" && c.ReceiverID != id {
			return "", errors.New("history Receiver identity differs from the signed batch")
		}
		return id, nil
	}
	if c.ReceiverID == "" {
		return "", errors.New("legacy history requires an explicit --history-receiver-id")
	}
	return c.ReceiverID, nil
}
func (c historyCLIConfig) open(state, root string, secret []byte, security batch.SecurityOptions) (*versionstore.Store, []byte, error) {
	if c.Directory == "" {
		if c.KeyFile != "" {
			return nil, nil, errors.New("serve-receiver history also requires --history-directory")
		}
		return nil, nil, nil
	}
	if c.MaxVersions <= 0 || c.MaxBytes <= 0 || c.MaxTotalBytes <= 0 || c.TTL <= 0 {
		return nil, nil, errors.New("history retention and quota values must be positive")
	}
	p, e := batch.Load(state, secret, security)
	if e != nil {
		return nil, nil, e
	}
	id, e := c.receiverID(p)
	if e != nil {
		return nil, nil, e
	}
	key, e := c.key(secret)
	if e != nil {
		return nil, nil, e
	}
	dir, e := filepath.Abs(c.Directory)
	if e != nil {
		clear(key)
		return nil, nil, e
	}
	targetRoot, e := filepath.Abs(root)
	if e != nil {
		clear(key)
		return nil, nil, e
	}
	store, e := versionstore.Open(versionstore.Options{Directory: dir, Root: targetRoot, ReceiverID: id, Secret: key, MaxVersionsPerFile: c.MaxVersions, MaxBytesPerFile: c.MaxBytes, MaxTotalBytes: c.MaxTotalBytes, TTL: c.TTL, ResolvePath: batch.SafeJoin})
	if e != nil {
		clear(key)
		return nil, nil, e
	}
	return store, key, nil
}
func rolePreflightFactory(o preflight.Options) func(*batch.Plan) http.Handler {
	return func(p *batch.Plan) http.Handler {
		id := preflight.HTTPIdentity{}
		if p != nil && o.Role == "receiver" && p.Security != nil {
			id.ReceiverID = p.Security.ReceiverID
			id.ReceiverKeyID = p.Security.ReceiverEvidenceKeyID
			id.PrivateKey = o.Security.ReceiverSigningKey
		}
		return preflight.NewHandlerForPlan(o, id, p)
	}
}
func executePreflight(ctx context.Context, o preflight.Options, print bool) error {
	report, e := preflight.Run(ctx, o)
	if e != nil {
		return e
	}
	if print {
		if e = printJSON(report); e != nil {
			return e
		}
	}
	if !report.Ready {
		return errors.New("preflight " + report.Status + ": required checks have not all passed")
	}
	return nil
}
func executeHistory(ctx context.Context, command, state, receiverURL string, c historyCLIConfig, secret []byte, security batch.SecurityOptions, httpClient *http.Client) error {
	p, e := batch.Load(state, secret, security)
	if e != nil {
		return e
	}
	id, e := c.receiverID(p)
	if e != nil {
		return e
	}
	if c.TaskID == "" {
		return errors.New("history command requires --version-task-id from the signed batch")
	}
	var entry batch.Entry
	found := false
	for _, candidate := range p.Entries {
		if candidate.TaskID == c.TaskID {
			entry = candidate
			found = true
			break
		}
	}
	if !found {
		return errors.New("version task is not present in the signed batch")
	}
	key, e := c.key(secret)
	if e != nil {
		return e
	}
	defer clear(key)
	client, e := batch.NewHistoryClient(receiverURL, id, key, httpClient)
	if e != nil {
		return e
	}
	switch command {
	case "versions":
		versions, e := client.List(ctx, p, entry)
		if e != nil {
			return e
		}
		return printJSON(versions)
	case "rollback":
		if len(c.VersionID) != 32 || !lowerHex(c.VersionID) || c.ExpectedGeneration == 0 || len(c.ExpectedCurrentHash) != 64 || !lowerHex(c.ExpectedCurrentHash) {
			return errors.New("rollback requires --version-id, positive --expected-generation and exact --expected-current-hash from a fresh versions listing")
		}
		v, e := client.Rollback(ctx, p, entry, versionstore.RollbackRequest{RelativePath: entry.RelativePath, VersionID: c.VersionID, ExpectedGeneration: c.ExpectedGeneration, ExpectedCurrentHash: c.ExpectedCurrentHash})
		if e != nil {
			return e
		}
		return printJSON(v)
	default:
		return errors.New("unknown history command")
	}
}
func lowerHex(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) == -1
}
