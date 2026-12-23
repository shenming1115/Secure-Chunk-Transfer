package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/capstone/secure-transfer/internal/agent"
	"github.com/capstone/secure-transfer/internal/configutil"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/preflight"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/taskack"
	"github.com/capstone/secure-transfer/internal/tlsutil"
	"github.com/nats-io/nats.go"
)

// Retain the lock handle until the operating system terminates this process.
// Main's return can precede the end of background workers, so explicitly
// unlocking in a defer would permit another instance before they stop. This
// process-lifetime owner must never be invoked or overwritten during shutdown.
var processInstanceLock func()

func main() {
	agentID := flag.String("id", "", "agent ID")
	natsURL := flag.String("nats", nats.DefaultURL, "NATS URL")
	natsUser := flag.String("nats-user", "", "NATS username")
	natsPassword := flag.String("nats-password", "", "NATS password")
	natsToken := flag.String("nats-token", "", "NATS token")
	natsCreds := flag.String("nats-creds", "", "NATS credentials file")
	natsCA := flag.String("nats-ca", "", "NATS TLS CA file")
	natsCert := flag.String("nats-cert", "", "NATS TLS client certificate")
	natsKey := flag.String("nats-key", "", "NATS TLS client key")
	useJetStream := flag.Bool("jetstream", false, "use durable JetStream task/result delivery")
	maxDeliver := flag.Int("jetstream-max-deliver", 8, "maximum JetStream deliveries before dead-letter handling")
	workers := flag.Int("workers", 2, "maximum concurrent chunk workers")
	maxChunkBytes := flag.Int64("max-chunk-bytes", 128<<20, "largest chunk this agent advertises and accepts")
	httpCA := flag.String("http-ca", "", "CA used to verify sender and receiver HTTPS certificates")
	httpCert := flag.String("http-cert", "", "per-agent HTTPS client certificate")
	httpKey := flag.String("http-key", "", "per-agent HTTPS client private key")
	httpServerName := flag.String("http-server-name", "", "optional HTTPS certificate server name override")
	httpTimeout := flag.Duration("http-timeout", 30*time.Second, "HTTP transfer timeout; 0 disables for explicitly budgeted slow transfers")
	debugListen := flag.String("debug-listen", "", "optional pprof and Prometheus-style metrics listen address")
	slow := flag.Duration("slow", 0, "sleep before processing each task")
	tamperRate := flag.Float64("tamper-rate", 0, "probability of tampering chunk bytes before upload")
	dropRate := flag.Float64("drop-rate", 0, "probability of dropping a task without upload or result")
	dropFirst := flag.Int("drop-first", 0, "deterministically drop the first N tasks before probabilistic drop-rate is applied")
	faultWindowStart := flag.String("fault-window-start", "", "evaluation-only RFC3339 timestamp for a bounded fault window")
	faultWindowDuration := flag.Duration("fault-window-duration", 0, "evaluation-only fault duration")
	faultWindowDropRate := flag.Float64("fault-window-drop-rate", 0, "drop probability only inside the fault window")
	faultWindowTamperRate := flag.Float64("fault-window-tamper-rate", 0, "tamper probability only inside the fault window")
	forgeCompletedRate := flag.Float64("forge-completed-rate", 0, "probability of publishing forged completed result without receiver receipt")
	staleDelay := flag.Duration("stale-delay", 0, "delay before publishing each result")
	duplicateResult := flag.Bool("duplicate-result", false, "fault injection: publish a second copy of each result with a distinct transport message ID")
	replayRate := flag.Float64("replay-rate", 0, "probability of replaying previous upload metadata/data")
	metadataTamperRate := flag.Float64("metadata-tamper-rate", 0, "probability of modifying authenticated chunk metadata before upload")
	onOffPeriod := flag.Int("on-off-period", 0, "deterministic on-off fault cycle length; zero disables")
	onOffMalicious := flag.Int("on-off-malicious", 0, "malicious tasks at the start of each on-off cycle")
	var s2 s2InjectionFlags
	flag.StringVar(&s2.faultLog, "fault-log", "", "S2: append each actual fault injection as a JSON line to this file (analysis only; default off)")
	flag.StringVar(&s2.staleContentFile, "stale-content-file", "", "S2: previous file version whose bytes replace the current chunk at the same offset")
	flag.Float64Var(&s2.staleContentRate, "stale-content-rate", 0, "S2: probability of uploading stale bytes from -stale-content-file")
	flag.StringVar(&s2.staleBundleManifest, "stale-bundle-manifest", "", "S2: previous version's manifest submitted with its own bytes (stale backup copy)")
	flag.StringVar(&s2.staleBundleFile, "stale-bundle-file", "", "S2: file matching -stale-bundle-manifest")
	flag.Float64Var(&s2.staleBundleRate, "stale-bundle-rate", 0, "S2: probability of submitting the stale bundle chunk")
	flag.StringVar(&s2.metadataTamperField, "metadata-tamper-field", "", "S2: field changed by -metadata-tamper-rate: offset (default), index, size, file_version, session")
	flag.Int64Var(&s2.rateLimitBPS, "rate-limit-bytes-per-second", 0, "S2: token-bucket limit on chunk downloads (slow-but-honest Agent); 0 disables")
	flag.Int64Var(&s2.rateLimitBurst, "rate-limit-burst-bytes", 0, "S2: token-bucket burst for -rate-limit-bytes-per-second")
	claimedAgentID := flag.String("claimed-agent-id", "", "fault injection: claim another agent identity during receiver upload")
	groundTruth := flag.String("ground-truth", "honest", "experiment label: honest, slow-honest, intermittently-unavailable, persistently-malicious, or on-off-malicious")
	randomSeed := flag.Int64("seed", 1, "deterministic fault-injection random seed; use a recorded nonzero value")
	heartbeatKeyFile := flag.String("heartbeat-key-file", "", "optional per-agent heartbeat HMAC key file")
	agentKeyFile := flag.String("agent-key-file", "", "optional Ed25519 private key file for signed Agent provenance")
	agentKeyID := flag.String("agent-key-id", "", "public keyring key ID corresponding to -agent-key-file")
	probeCoordinatorKeys := flag.String("preflight-coordinator-public-keyring", "", "trusted Coordinator Ed25519 keyring for authenticated routing probes")
	instanceLockDir := flag.String("instance-lock-dir", filepath.Join(os.TempDir(), "secure-transfer-agent-locks"), "shared local lock directory; concurrent processes using one Agent identity are rejected")
	provenance := flag.Bool("evidence-provenance-v1", false, "sign actual uploaded content for provenance policy (buffered upload)")
	provenanceV2 := flag.Bool("evidence-provenance-v2", false, "require destination-bound actual-content proof v3 (manifest v2/v3/v4)")
	flag.Parse()
	observability.Start(*debugListen)

	id := *agentID
	if id == "" {
		id = "agent-" + time.Now().Format("20060102150405")
	}
	unlockInstance, err := agent.AcquireInstanceLock(*instanceLockDir, id)
	if err != nil {
		log.Fatal(err)
	}
	processInstanceLock = unlockInstance
	if *workers < 1 {
		log.Fatal("-workers must be at least 1")
	}
	if *httpTimeout < 0 {
		log.Fatal("-http-timeout must be non-negative")
	}
	if *maxDeliver < 1 {
		log.Fatal("-jetstream-max-deliver must be at least 1")
	}
	var faultWindow *agent.FaultWindow
	if *faultWindowStart != "" {
		start, parseErr := time.Parse(time.RFC3339Nano, *faultWindowStart)
		if parseErr != nil || *faultWindowDuration <= 0 || *faultWindowDropRate < 0 || *faultWindowDropRate > 1 || *faultWindowTamperRate < 0 || *faultWindowTamperRate > 1 {
			log.Fatal("invalid fault window start, duration, or rate")
		}
		faultWindow = &agent.FaultWindow{StartAt: start, Duration: *faultWindowDuration, DropRate: *faultWindowDropRate, TamperRate: *faultWindowTamperRate}
	} else if *faultWindowDuration != 0 || *faultWindowDropRate != 0 || *faultWindowTamperRate != 0 {
		log.Fatal("fault-window-start is required with fault-window settings")
	}
	var heartbeatKey []byte
	if *heartbeatKeyFile != "" {
		loaded, loadErr := configutil.LoadSecret("", *heartbeatKeyFile, "")
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		heartbeatKey = loaded
	}
	var agentPrivateKey ed25519.PrivateKey
	if (*agentKeyFile == "") != (*agentKeyID == "") {
		log.Fatal("-agent-key-file and -agent-key-id must be supplied together")
	}
	if (*provenance || *provenanceV2) && *agentKeyFile == "" {
		log.Fatal("evidence provenance requires Agent identity key")
	}
	if *agentKeyFile != "" {
		loaded, loadErr := transfercrypto.LoadAgentPrivateKey(*agentKeyFile)
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		agentPrivateKey = loaded
	}
	if *probeCoordinatorKeys != "" {
		if ring, err := identity.Load(*probeCoordinatorKeys); err != nil || ring == nil {
			log.Fatal("invalid preflight Coordinator public keyring")
		}
	}
	probe := preflight.NewAgentProbeHandler(preflight.AgentProbeOptions{AgentID: id, AgentKeyID: *agentKeyID, CoordinatorKeyringPath: *probeCoordinatorKeys, PrivateKey: agentPrivateKey, HeartbeatKey: heartbeatKey})
	extraCapabilities := []string{}
	if probe.Enabled() {
		extraCapabilities = append(extraCapabilities, preflight.ProbeCapability)
	}
	if *provenanceV2 {
		extraCapabilities = append(extraCapabilities, preflight.ProvenanceV2Capability)
	} else {
		extraCapabilities = append(extraCapabilities, preflight.EvidenceV0Capability)
	}

	nc, err := natsutil.Connect(natsutil.Config{URL: *natsURL, Name: "secure-transfer-agent-" + id, User: *natsUser, Password: *natsPassword, Token: *natsToken, Creds: *natsCreds, CA: *natsCA, Cert: *natsCert, Key: *natsKey})
	if err != nil {
		log.Fatal(err)
	}
	defer nc.Close()
	var js nats.JetStreamContext
	if *useJetStream {
		js, err = nc.JetStream()
		if err != nil {
			log.Fatal(err)
		}
		if err := waitForTransferStream(js, 30*time.Second); err != nil {
			log.Fatal(err)
		}
	}

	s2Opened, err := s2.open(id)
	if err != nil {
		log.Fatal(err)
	}
	defer s2Opened.close()
	faultConfig := agent.FaultConfig{
		Slow:               *slow,
		TamperRate:         *tamperRate,
		DropRate:           *dropRate,
		DropFirst:          *dropFirst,
		ForgeCompletedRate: *forgeCompletedRate,
		StaleDelay:         *staleDelay,
		ReplayRate:         *replayRate,
		MetadataTamperRate: *metadataTamperRate,
		OnOffPeriod:        *onOffPeriod,
		OnOffMalicious:     *onOffMalicious,
		ClaimedAgentID:     *claimedAgentID,
		Window:             faultWindow,
	}
	s2Opened.apply(&faultConfig, s2)
	faults := agent.NewFaultInjector(faultConfig, *randomSeed)
	httpClient, err := tlsutil.HTTPClient(*httpCA, *httpCert, *httpKey, *httpServerName, *httpTimeout)
	if err != nil {
		log.Fatal(err)
	}
	worker := agent.NewWorkerWithFaults(id, httpClient, faults)
	if len(agentPrivateKey) > 0 {
		worker.SetAgentIdentity(*agentKeyID, agentPrivateKey)
	}
	worker.EvidenceProvenance = *provenance
	if *provenance && *provenanceV2 {
		log.Fatal("select exactly one evidence protocol")
	}
	worker.EvidenceProvenanceV2 = *provenanceV2
	log.Printf("Agent evidence_provenance_v1=%t evidence_provenance_v2=%t", *provenance, *provenanceV2)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)

	heartbeatStop := make(chan struct{})
	defer close(heartbeatStop)
	var inFlight atomic.Int64
	publishHeartbeat(nc, id, *groundTruth, int(inFlight.Load()), *workers, *maxChunkBytes, heartbeatKey, *agentKeyID, agentPrivateKey, extraCapabilities...)
	go heartbeatLoop(nc, id, *groundTruth, &inFlight, *workers, *maxChunkBytes, heartbeatKey, *agentKeyID, agentPrivateKey, heartbeatStop, extraCapabilities...)
	semaphore := make(chan struct{}, *workers)
	taskCache := agent.NewTaskDeduplicator(4096, 15*time.Minute)

	handleTask := func(msg *nats.Msg) {
		if preflight.IsProbeMessage(msg.Data) {
			probe.Handle(nc, msg)
			if *useJetStream {
				_ = msg.Ack()
			}
			return
		}
		semaphore <- struct{}{}
		inFlight.Add(1)
		observability.Set("agent_in_flight", inFlight.Load())
		go func() {
			defer func() { observability.Set("agent_in_flight", inFlight.Add(-1)); <-semaphore }()
			observability.Add("agent_tasks_total", 1)
			if *useJetStream {
				if metadata, metadataErr := msg.Metadata(); metadataErr == nil && metadata.NumDelivered >= uint64(*maxDeliver) {
					publishDeadLetter(nc, js, msg, id, "max_deliver_exceeded")
					_ = msg.Term()
					return
				}
			}
			var task protocol.ChunkTask
			if err := json.Unmarshal(msg.Data, &task); err != nil {
				log.Printf("invalid task: %v", err)
				if *useJetStream {
					publishDeadLetter(nc, js, msg, id, "invalid_json")
					_ = msg.Term()
				}
				return
			}
			if task.Chunk.Size > *maxChunkBytes {
				log.Printf("agent=%s rejecting chunk=%d size=%d above max=%d", id, task.Chunk.Index, task.Chunk.Size, *maxChunkBytes)
				if *useJetStream {
					publishDeadLetter(nc, js, msg, id, "chunk_above_agent_limit")
					_ = msg.Term()
				}
				return
			}
			if task.AgentHint != "" && task.AgentHint != id {
				log.Printf("agent=%s rejecting assignment for target=%s chunk=%d", id, task.AgentHint, task.Chunk.Index)
				if *useJetStream {
					_ = msg.Term()
				}
				return
			}

			log.Printf("agent=%s processing chunk=%d attempt=%d", id, task.Chunk.Index, task.Attempt)
			if shouldAvoidAgent(task.AvoidAgents, id) {
				log.Printf("agent=%s requeueing chunk=%d attempt=%d due to avoid_agents hint", id, task.Chunk.Index, task.Attempt)
				if *useJetStream {
					_ = msg.NakWithDelay(time.Second)
				} else if err := nc.Publish(protocol.SubjectChunkTasks, msg.Data); err != nil {
					log.Printf("requeue avoided task failed: %v", err)
				} else if err := nc.Flush(); err != nil {
					log.Printf("flush avoided task failed: %v", err)
				}
				return
			}
			if worker.ShouldDropTask() {
				faults.RecordDrop(task)
				log.Printf("agent=%s dropping chunk=%d attempt=%d due to fault injection", id, task.Chunk.Index, task.Attempt)
				if *useJetStream {
					_ = msg.NakWithDelay(time.Second)
				}
				return
			}
			var progressStop chan struct{}
			if *useJetStream {
				progressStop = make(chan struct{})
				go func() {
					ticker := time.NewTicker(500 * time.Millisecond)
					defer ticker.Stop()
					for {
						select {
						case <-ticker.C:
							if err := msg.InProgress(); err != nil {
								log.Printf("in-progress acknowledgement failed: %v", err)
							}
						case <-progressStop:
							return
						}
					}
				}()
			}
			result, reused, executeErr := taskCache.Execute(context.Background(), id, task, func() protocol.ChunkResult {
				return worker.ProcessTask(context.Background(), task)
			})
			if progressStop != nil {
				close(progressStop)
			}
			if executeErr != nil {
				log.Printf("agent=%s cannot confirm task termination chunk=%d attempt=%d: %v", id, task.Chunk.Index, task.Attempt, executeErr)
				if *useJetStream {
					_ = msg.NakWithDelay(time.Second)
				}
				return
			}
			if reused {
				log.Printf("agent=%s reused original terminal result chunk=%d attempt=%d without upload", id, task.Chunk.Index, task.Attempt)
			}
			observability.Add("agent_results_total", 1)
			if !reused {
				observability.Add("agent_processing_milliseconds_total", result.DurationMS)
			}

			data, err := json.Marshal(result)
			if err != nil {
				log.Printf("marshal result failed: %v", err)
				return
			}
			resultMessageID := fmt.Sprintf("result:%s:%s:%d:%d:%s", result.FileID, result.SessionID, result.ChunkIndex, result.Attempt, result.AgentID)
			if err := natsutil.PublishWithID(nc, js, *useJetStream, protocol.SubjectChunkResults, resultMessageID, data); err != nil {
				log.Printf("publish result failed: %v", err)
				if *useJetStream {
					_ = msg.NakWithDelay(time.Second)
				}
				return
			}
			if *duplicateResult {
				if err := natsutil.PublishWithID(nc, js, *useJetStream, protocol.SubjectChunkResults, resultMessageID+":duplicate", data); err != nil {
					log.Printf("publish duplicate result failed: %v", err)
				} else {
					log.Printf("agent=%s published duplicate result for chunk=%d attempt=%d", id, result.ChunkIndex, result.Attempt)
				}
			}
			if len(agentPrivateKey) == ed25519.PrivateKeySize || len(heartbeatKey) > 0 {
				ack, ackErr := taskack.New(task, result, id, *agentKeyID, agentPrivateKey, heartbeatKey)
				if ackErr == nil {
					var ackData []byte
					ackData, ackErr = json.Marshal(ack)
					if ackErr == nil {
						ackErr = nc.Publish(taskack.Subject, ackData)
					}
					if ackErr == nil {
						ackErr = nc.FlushTimeout(5 * time.Second)
					}
				}
				if ackErr != nil {
					log.Printf("agent=%s task-done acknowledgement failed: %v", id, ackErr)
					if *useJetStream {
						_ = msg.NakWithDelay(time.Second)
					}
					return
				}
			}
			if *useJetStream {
				if err := msg.AckSync(); err != nil {
					log.Printf("double acknowledgement failed: %v", err)
				}
			}
			log.Printf("agent=%s chunk=%d result=%s receiver=%s reason=%s error=%s duration_ms=%d",
				id, result.ChunkIndex, result.Status, result.ReceiverStatus, result.ReceiverReason, result.Error, result.DurationMS)
		}()
	}

	targetSubject := protocol.TargetedTaskSubject(id)
	var targetSub *nats.Subscription
	if *useJetStream {
		backoff := jetStreamBackoff(*maxDeliver)
		targetSub, err = js.Subscribe(targetSubject, handleTask, nats.Durable("agent-target-v2-"+protocol.SanitizeAgentID(id)), nats.ManualAck(), nats.AckExplicit(), nats.DeliverNew(), nats.MaxDeliver(*maxDeliver), nats.BackOff(backoff))
	} else {
		targetSub, err = nc.Subscribe(targetSubject, handleTask)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer targetSub.Unsubscribe()

	var sharedSub *nats.Subscription
	if *useJetStream {
		backoff := jetStreamBackoff(*maxDeliver)
		sharedSub, err = js.QueueSubscribe(protocol.SubjectChunkTasks, protocol.AgentQueueGroup, handleTask, nats.Durable("replica-agents-v2"), nats.ManualAck(), nats.AckExplicit(), nats.DeliverNew(), nats.MaxDeliver(*maxDeliver), nats.BackOff(backoff))
	} else {
		sharedSub, err = nc.QueueSubscribe(protocol.SubjectChunkTasks, protocol.AgentQueueGroup, handleTask)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer sharedSub.Unsubscribe()
	if err := nc.Flush(); err != nil {
		log.Fatal(err)
	}

	log.Printf("agent %s listening on targeted=%s shared=%s queue=%s", id, targetSubject, protocol.SubjectChunkTasks, protocol.AgentQueueGroup)
	<-stop
	log.Printf("agent %s shutting down", id)
}

func jetStreamBackoff(maxDeliver int) []time.Duration {
	values := []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}
	if maxDeliver < len(values) {
		return values[:maxDeliver]
	}
	return values
}

func publishDeadLetter(nc *nats.Conn, js nats.JetStreamContext, original *nats.Msg, agentID, reason string) {
	payload, _ := json.Marshal(map[string]any{"timestamp": time.Now().UTC(), "agent_id": agentID, "reason": reason, "subject": original.Subject, "data": string(original.Data)})
	messageID := fmt.Sprintf("dlq:%s:%s:%d", agentID, reason, time.Now().UnixNano())
	if err := natsutil.PublishWithID(nc, js, true, protocol.SubjectDeadLetter, messageID, payload); err != nil {
		log.Printf("dead-letter publish failed: %v", err)
	}
}

func waitForTransferStream(js nats.JetStreamContext, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := js.StreamInfo(natsutil.TransferStream); err == nil {
			return nil
		} else if !errors.Is(err, nats.ErrStreamNotFound) {
			return fmt.Errorf("query JetStream transfer stream: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("JetStream transfer stream was not created within %s", timeout)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func heartbeatLoop(nc *nats.Conn, id, groundTruth string, inFlight *atomic.Int64, capacity int, maxChunkBytes int64, key []byte, agentKeyID string, agentPrivateKey ed25519.PrivateKey, stop <-chan struct{}, extraCapabilities ...string) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			publishHeartbeat(nc, id, groundTruth, int(inFlight.Load()), capacity, maxChunkBytes, key, agentKeyID, agentPrivateKey, extraCapabilities...)
		case <-stop:
			return
		}
	}
}

func publishHeartbeat(nc *nats.Conn, id, groundTruth string, inFlight, capacity int, maxChunkBytes int64, key []byte, agentKeyID string, agentPrivateKey ed25519.PrivateKey, extraCapabilities ...string) {
	heartbeat := protocol.AgentHeartbeat{
		ProtocolVersion: 2,
		AgentID:         id,
		Timestamp:       time.Now(),
		Status:          "ready",
		Capabilities:    []string{"chunk-transfer", taskack.Capability},
		InFlight:        inFlight,
		Capacity:        capacity,
		MaxConcurrency:  capacity,
		AvailableSlots:  max(0, capacity-inFlight),
		MaxChunkBytes:   maxChunkBytes,
		GroundTruth:     groundTruth,
	}
	heartbeat.Capabilities = append(heartbeat.Capabilities, extraCapabilities...)
	if len(key) > 0 {
		heartbeat.Signature = transfercrypto.SignHeartbeat(key, heartbeat)
	}
	if len(agentPrivateKey) == ed25519.PrivateKeySize {
		heartbeat.AgentKeyID = agentKeyID
		heartbeat.RequestID, _ = transfercrypto.NewRequestID()
		heartbeat.AgentSignature = transfercrypto.SignAgentHeartbeat(agentPrivateKey, heartbeat)
	}
	data, err := json.Marshal(heartbeat)
	if err != nil {
		log.Printf("marshal heartbeat failed: %v", err)
		return
	}
	if err := nc.Publish(protocol.SubjectAgentHeartbeat, data); err != nil {
		log.Printf("publish heartbeat failed: %v", err)
	}
}

func shouldAvoidAgent(avoid []string, id string) bool {
	for _, agentID := range avoid {
		if agentID == id {
			return true
		}
	}
	return false
}
