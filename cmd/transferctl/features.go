package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/capstone/secure-transfer/internal/batch"
	"github.com/capstone/secure-transfer/internal/capability"
	"github.com/capstone/secure-transfer/internal/evaluation"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/preflight"
	"github.com/capstone/secure-transfer/internal/qos"
	"github.com/capstone/secure-transfer/internal/tlsutil"
	"github.com/capstone/secure-transfer/internal/transferctl"
)

type consoleFeatureOptions struct {
	ReplayRoot                                                          string
	HistoryReceiverID                                                   string
	StateRoot, SenderURL, ReceiverURL, SourceRoot, DestinationRoot      string
	NATS                                                                natsutil.Config
	ComparisonRoot, ComparisonAssets, ComparisonProject, ComparisonNATS string
	HistoryManagementKeyFile                                            string
	CA, Cert, Key, ServerName                                           string
	Secret                                                              []byte
	Security                                                            batch.SecurityOptions
}
type comparisonBridge struct {
	manager *evaluation.ComparisonManager
	ctx     context.Context
}

func comparisonError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, evaluation.ErrComparisonBusy) {
		return transferctl.ConsoleFeatureError{Status: 409, Code: "comparison_already_running"}
	}
	if errors.Is(err, evaluation.ErrComparisonNotFound) {
		return transferctl.ConsoleFeatureError{Status: 404, Code: "comparison_not_found"}
	}
	return transferctl.ConsoleFeatureError{Status: 503, Code: "comparison_configuration_or_execution_unavailable"}
}
func raw(v any, err error) (json.RawMessage, error) {
	if err != nil {
		return nil, err
	}
	b, e := json.Marshal(v)
	return b, e
}
func (b comparisonBridge) Start(r transferctl.ConsoleComparisonRequest) (json.RawMessage, error) {
	v, e := b.manager.Start(b.ctx, evaluation.ComparisonRequest{Scenario: r.Scenario, Seed: r.Seed, Repetitions: r.Repetitions})
	return raw(v, comparisonError(e))
}
func (b comparisonBridge) List() (json.RawMessage, error) { return raw(b.manager.List(), nil) }
func (b comparisonBridge) Snapshot(id string) (json.RawMessage, error) {
	v, e := b.manager.Snapshot(id)
	return raw(v, comparisonError(e))
}
func (b comparisonBridge) Cancel(id string) error { return comparisonError(b.manager.Cancel(id)) }
func (b comparisonBridge) Export(id, format string) ([]byte, error) {
	v, e := b.manager.Export(id, format)
	return v, comparisonError(e)
}

// Public trust configuration must supply the same capability verifier as a
// Coordinator runtime. The private issuer remains independently validated
// against the signed plan by preflight; missing trust is never synthesized.
func completeConsoleSecurity(p *batch.Plan, sec batch.SecurityOptions) batch.SecurityOptions {
	if sec.CapabilityVerifier == nil && sec.CoordinatorKeys != nil && sec.AgentKeys != nil {
		sec.CapabilityVerifier = capability.NewVerifier(sec.CoordinatorKeys, sec.AgentKeys, 100000)
	}
	if p.Security != nil && sec.CapabilityIssuer == nil && len(sec.CoordinatorSigningKey) == 64 {
		sec.CapabilityIssuer = &capability.Issuer{IssuerID: p.Security.CoordinatorID, KeyID: p.Security.CoordinatorKeyID, PrivateKey: sec.CoordinatorSigningKey, TTL: time.Minute}
	}
	return sec
}

func consoleFeatures(ctx context.Context, o consoleFeatureOptions, mon *transferctl.BatchMonitor) (transferctl.ConsoleFeatures, func(), error) {
	f := transferctl.ConsoleFeatures{}
	closeFeatures := func() {}
	if o.ReplayRoot != "" {
		catalog, err := transferctl.NewReplayCatalog(transferctl.ReplayOptions{Root: o.ReplayRoot, Secret: o.Secret, Security: o.Security})
		if err != nil {
			return f, closeFeatures, err
		}
		f.Replay = catalog
		closeFeatures = catalog.Close
	}
	p, e := batch.Load(o.StateRoot, o.Secret, o.Security)
	if e != nil {
		return f, closeFeatures, e
	}
	o.Security = completeConsoleSecurity(p, o.Security)
	client, e := tlsutil.HTTPClient(o.CA, o.Cert, o.Key, o.ServerName, 7*time.Second)
	if e != nil {
		return f, closeFeatures, e
	}
	if o.ComparisonRoot != "" {
		manager, e := evaluation.NewComparisonManager(evaluation.ComparisonOptions{WorkRoot: o.ComparisonRoot, ProjectRoot: o.ComparisonProject, BinaryDirectory: o.ComparisonAssets, NATSServer: o.ComparisonNATS, RunTimeout: 20 * time.Second})
		if e != nil {
			return f, closeFeatures, e
		}
		f.Comparisons = comparisonBridge{manager, ctx}
		previousClose := closeFeatures
		closeFeatures = func() { manager.Close(); previousClose() }
	}
	if o.SenderURL != "" {
		f.Preflight = func(ctx context.Context) (json.RawMessage, error) {
			ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
			defer cancel()
			v, e := preflight.Run(ctx, preflight.Options{StateRoot: o.StateRoot, SourceRoot: o.SourceRoot, DestinationRoot: o.DestinationRoot, SenderURL: o.SenderURL, ReceiverURL: o.ReceiverURL, Secret: o.Secret, Security: o.Security, NATS: o.NATS, Client: client, HeartbeatTTL: 5 * time.Second, ObserveTimeout: 2 * time.Second, RequireTaskDone: true})
			return raw(v, e)
		}
	}
	f.Network = func(ctx context.Context) (json.RawMessage, error) {
		var senderLimiter *qos.LimiterSnapshot
		senderTaskLimiters := map[string]qos.LimiterSnapshot{}
		var senderObservedAt *time.Time
		if o.SenderURL != "" {
			statsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			stats, statsErr := batch.FetchSenderQoS(statsCtx, client, o.SenderURL, p, o.Secret, false)
			cancel()
			if statsErr == nil {
				senderLimiter = &stats.Global
				senderObservedAt = &stats.At
				for _, e := range p.Entries {
					if t, ok := stats.Tasks[e.TaskID]; ok {
						senderTaskLimiters[e.TaskID] = t
					}
				}
			}
		}
		v, e := qos.ReadCheckpointSnapshot(filepath.Join(o.StateRoot, "qos-network.checkpoint.json"), p.Digest(), o.Secret)
		if errors.Is(e, os.ErrNotExist) {
			return raw(map[string]any{"enabled": false, "current": false, "reason": "network_feedback_not_enabled"}, nil)
		}
		if e != nil {
			return nil, transferctl.ConsoleFeatureError{Status: 503, Code: "network_checkpoint_unverifiable"}
		}
		return raw(struct {
			Snapshot                qos.NetworkSnapshot            `json:"snapshot"`
			Current                 bool                           `json:"current"`
			SenderLimiter           *qos.LimiterSnapshot           `json:"sender_limiter"`
			SenderLimiterObservedAt *time.Time                     `json:"sender_limiter_observed_at,omitempty"`
			SenderTaskLimiters      map[string]qos.LimiterSnapshot `json:"sender_task_limiters"`
		}{v, mon.Snapshot().ConnectionState == transferctl.Connected, senderLimiter, senderObservedAt, senderTaskLimiters}, nil)
	}
	if o.HistoryManagementKeyFile != "" {
		if e := connectConsoleHistory(&f, o, p, client); e != nil {
			closeFeatures()
			return f, func() {}, e
		}
	}
	return f, closeFeatures, nil
}
