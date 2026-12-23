// Package preflight performs bounded, read-only transfer checks and temporary
// access probes. A ready report is a point-in-time observation, not a guarantee
// that credentials, files or available space cannot subsequently change.
package preflight

import (
	"context"
	"net/http"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/natsutil"
)

const Version = 1

type HistoryEstimator interface {
	EstimateAdditionalBytes(relative string, newSize int64) (uint64, error)
}

type Options struct {
	AllowRemoteEndpoints                   bool
	Role                                   string // coordinator (default), sender, or receiver
	StateRoot, SourceRoot, DestinationRoot string
	SenderURL, ReceiverURL, Conflict       string
	Secret                                 []byte
	Security                               batch.SecurityOptions
	NATS                                   natsutil.Config
	Client                                 *http.Client
	HeartbeatKeys                          map[string][]byte
	HeartbeatTTL, ObserveTimeout           time.Duration
	RequireTaskDone                        bool
	History                                HistoryEstimator
	HistoryDirectory                       string
}

// Report is safe to expose to the local console. It deliberately contains no
// absolute paths, endpoints, credentials, raw errors or private manifest data.
type Report struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	BatchID     string    `json:"batch_id,omitempty"`
	PlanDigest  string    `json:"plan_digest,omitempty"`
	Status      string    `json:"status"`
	Ready       bool      `json:"ready"`
	Checks      []Check   `json:"checks"`
	Agents      []Agent   `json:"agents"`
}

type Check struct {
	ID             string  `json:"id"`
	Role           string  `json:"role"`
	Status         string  `json:"status"`
	Required       bool    `json:"required"`
	Code           string  `json:"code"`
	AvailableBytes *uint64 `json:"available_bytes,omitempty"`
	RequiredBytes  *uint64 `json:"required_bytes,omitempty"`
}

type Agent struct {
	ID            string `json:"id"`
	Authenticated bool   `json:"authenticated"`
	Compatible    bool   `json:"compatible"`
	RouteStatus   string `json:"route_status"`
	Reason        string `json:"reason"`
}

func (r *Report) add(id, role, status, code string, required bool) {
	r.Checks = append(r.Checks, Check{ID: id, Role: role, Status: status, Code: code, Required: required})
}
func (r *Report) finish() {
	r.Status = "ready"
	for _, c := range r.Checks {
		if c.Required && c.Status == "fail" {
			r.Status = "blocked"
			break
		}
	}
	if r.Status != "blocked" {
		for _, c := range r.Checks {
			if c.Required && c.Status == "unknown" {
				r.Status = "inconclusive"
				break
			}
		}
	}
	r.Ready = r.Status == "ready"
}

func Run(ctx context.Context, o Options) (Report, error) {
	r, p := local(ctx, o)
	if p == nil {
		r.finish()
		return r, nil
	}
	role := o.Role
	if role == "" {
		role = "coordinator"
	}
	if role == "coordinator" {
		remote(ctx, o, p, "sender", o.SenderURL, &r)
		remote(ctx, o, p, "receiver", o.ReceiverURL, &r)
		observeAgents(ctx, o, p, &r)
	}
	r.finish()
	return r, nil
}
