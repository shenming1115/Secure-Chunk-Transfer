package main

// Multi-receiver ("one-to-many") coordination. See docs/multi-receiver/DESIGN.md.
//
// Each Receiver is a lane with its own scheduler.State (chunk state, attempts,
// checkpoint, final verification). All lanes share one Agent ledger: every
// lane's State.Agents points at the same map, so each Receiver's receipt is
// applied by the unchanged State.ApplyVerifiedResult and updates the same
// per-Agent Security Trust / Operational Reliability. No trust computation is
// added or changed here. This file is only entered when two or more Receivers
// are configured; a single Receiver keeps the stage0 loop in main.go.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/capstone/secure-transfer/internal/capability"
	transfercrypto "github.com/capstone/secure-transfer/internal/crypto"
	"github.com/capstone/secure-transfer/internal/identity"
	"github.com/capstone/secure-transfer/internal/manifest"
	transfermetrics "github.com/capstone/secure-transfer/internal/metrics"
	"github.com/capstone/secure-transfer/internal/natsutil"
	"github.com/capstone/secure-transfer/internal/observability"
	"github.com/capstone/secure-transfer/internal/preflight"
	"github.com/capstone/secure-transfer/internal/protocol"
	"github.com/capstone/secure-transfer/internal/receiver"
	"github.com/capstone/secure-transfer/internal/reload"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"github.com/nats-io/nats.go"
)

const (
	laneStatusActive   = "active"
	laneStatusVerified = "verified"
	laneStatusFailed   = "failed"

	defaultLaneProbeInterval = 2 * time.Second

	// Receiver finalization reads the whole file three times: the staging hash
	// and the double-read post-publication snapshot. The budget assumes at least
	// finalConfirmMinBytesPerSecond per read on top of a fixed allowance.
	finalConfirmBaseTimeout       = time.Minute
	finalConfirmHashReads         = 3
	finalConfirmMinBytesPerSecond = 20 << 20
	receiverLifecycleFinalizing   = "finalizing"
)

type laneSpec struct {
	ID  string
	URL string
}

// parseReceiverLanes parses "id=url,id=url". IDs and URLs are public
// identifiers; no key material is accepted on the command line.
func parseReceiverLanes(spec string) ([]laneSpec, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var lanes []laneSpec
	seenID := make(map[string]bool)
	seenURL := make(map[string]bool)
	for _, item := range strings.Split(spec, ",") {
		id, rawURL, ok := strings.Cut(strings.TrimSpace(item), "=")
		id, rawURL = strings.TrimSpace(id), strings.TrimSpace(rawURL)
		if !ok || id == "" || rawURL == "" {
			return nil, fmt.Errorf("invalid -receivers entry %q; expected id=url", item)
		}
		if protocol.SanitizeAgentID(id) != id {
			return nil, fmt.Errorf("receiver ID %q may contain only letters, digits, '-' and '_'", id)
		}
		parsed, err := url.Parse(rawURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return nil, fmt.Errorf("receiver %s has an invalid http(s) URL", id)
		}
		if seenID[id] || seenURL[rawURL] {
			return nil, fmt.Errorf("duplicate receiver ID or URL in -receivers (%s)", id)
		}
		seenID[id], seenURL[rawURL] = true, true
		lanes = append(lanes, laneSpec{ID: id, URL: rawURL})
	}
	if len(lanes) > manifest.MaxRecipients {
		return nil, fmt.Errorf("at most %d receivers are supported", manifest.MaxRecipients)
	}
	return lanes, nil
}

// validateLanesAgainstManifest requires the configured lanes to be exactly the
// recipients the authenticated manifest lists, when it lists any.
func validateLanesAgainstManifest(lanes []laneSpec, m *manifest.Manifest) error {
	if m == nil || len(m.Recipients) == 0 {
		return nil
	}
	listed := make(map[string]bool, len(m.Recipients))
	for _, id := range m.Recipients {
		listed[id] = true
	}
	if len(lanes) != len(m.Recipients) {
		return fmt.Errorf("-receivers configures %d receivers but the manifest lists %d recipients", len(lanes), len(m.Recipients))
	}
	for _, lane := range lanes {
		if !listed[lane.ID] {
			return fmt.Errorf("receiver %s is not a recipient listed in the manifest", lane.ID)
		}
	}
	return nil
}

type receiverLane struct {
	ID             string
	URL            string
	State          *scheduler.State
	CheckpointPath string
	Checkpoint     scheduler.CheckpointMetadata
	Status         string
	Reason         string
	FinalHash      string
	// unreachableSince is the UnixNano time of the first failed health probe
	// in the current outage; zero while the Receiver answers.
	unreachableSince atomic.Int64
	// Probe state is owned by the coordinator loop. Workers only send immutable
	// results, so health transitions cannot race with a publication snapshot.
	probeReady           bool
	probeGeneration      uint64
	lastProbeSequence    uint64
	finalProbeGeneration uint64
	// finalDeadline bounds the wait for a confirmed final status.
	finalDeadline    time.Time
	finalizingLogged bool
	// Valid only during one publication pass, when nothing but that pass and
	// probe results (which refresh it) can change this lane's leases.
	cachedLeases      int
	cachedLeasesValid bool
}

func (l *receiverLane) activeLeases() int {
	if l.cachedLeasesValid {
		return l.cachedLeases
	}
	return activeChunkLeases(l.State)
}

func (l *receiverLane) cacheActiveLeases() {
	l.cachedLeases, l.cachedLeasesValid = activeChunkLeases(l.State), true
}

// finalConfirmBudget returns how long a lane may wait for its final status.
func finalConfirmBudget(o multiReceiverOptions) time.Duration {
	if o.finalConfirmTimeout > 0 {
		return o.finalConfirmTimeout
	}
	var hashing time.Duration
	if o.m != nil && o.m.TotalFileSize > 0 {
		hashing = time.Duration(float64(o.m.TotalFileSize) * finalConfirmHashReads / finalConfirmMinBytesPerSecond * float64(time.Second))
	}
	return finalConfirmBaseTimeout + hashing
}

func (l *receiverLane) done() bool { return l.Status != laneStatusActive }

func (l *receiverLane) paused() bool { return l.unreachableSince.Load() != 0 }

func laneCheckpointPath(base, laneID string) string {
	if base == "" {
		return ""
	}
	return base + "." + laneID
}

func laneMessageID(base, laneID string) string {
	return base + ":rcv:" + laneID
}

// newLaneStates creates one scheduler.State per lane and makes every lane
// share the first lane's Agent ledger.
func newReceiverLanes(specs []laneSpec, newState func() *scheduler.State, checkpointBase string) []*receiverLane {
	lanes := make([]*receiverLane, 0, len(specs))
	for _, spec := range specs {
		lanes = append(lanes, &receiverLane{ID: spec.ID, URL: spec.URL, State: newState(), CheckpointPath: laneCheckpointPath(checkpointBase, spec.ID), Status: laneStatusActive})
	}
	shareAgentLedger(lanes)
	return lanes
}

// shareAgentLedger points every lane at one Agent statistics map so Security
// Trust and Operational Reliability remain a single per-Agent value.
func shareAgentLedger(lanes []*receiverLane) {
	if len(lanes) == 0 {
		return
	}
	shared := lanes[0].State.Agents
	for _, lane := range lanes[1:] {
		lane.State.Agents = shared
	}
}

// routeLaneResult returns the lane that owns result, or a bounded reason why
// it cannot be attributed to any lane.
func routeLaneResult(lanes map[string]*receiverLane, result protocol.ChunkResult) (*receiverLane, string) {
	if result.ReceiverID == "" {
		return nil, "missing_receiver_id"
	}
	lane := lanes[result.ReceiverID]
	if lane == nil {
		return nil, "unknown_receiver_id"
	}
	if result.Receipt != nil && result.Receipt.DestinationID != "" && result.Receipt.DestinationID != lane.ID {
		return nil, "receipt_destination_mismatch"
	}
	if lane.done() {
		return nil, "lane_already_" + lane.Status
	}
	return lane, ""
}

// failLane ends one lane without touching the others. Its outstanding leases
// are released from the shared Agent ledger so Agent capacity is not leaked;
// this is lane bookkeeping, not a trust update.
func failLane(lane *receiverLane, reason string) {
	if lane.done() {
		return
	}
	for _, chunk := range lane.State.Chunks {
		if chunk.State != scheduler.StateInProgress {
			continue
		}
		if stats := lane.State.Agents[chunk.AssignedAgent]; stats != nil && stats.ActiveAssignments > 0 {
			stats.ActiveAssignments--
		}
		chunk.State = scheduler.StateFailed
		chunk.LastError = "receiver_lane_failed: " + reason
		chunk.LeaseDeadline = time.Time{}
	}
	lane.Status = laneStatusFailed
	lane.Reason = reason
}

func activeLaneLeases(lanes []*receiverLane) int {
	total := 0
	for _, lane := range lanes {
		total += lane.activeLeases()
	}
	return total
}

func lanePublicationAllowed(lane *receiverLane, maxInFlight int) bool {
	return !lane.done() && !lane.paused() && (maxInFlight <= 0 || lane.activeLeases() < maxInFlight)
}

func allLanesDone(lanes []*receiverLane) bool {
	for _, lane := range lanes {
		if !lane.done() {
			return false
		}
	}
	return true
}

type laneTask struct {
	lane  *receiverLane
	chunk int
}

// interleaveLaneTasks orders due work as (r1,c0),(r2,c0),...,(r1,c1),... so
// publication alternates between Receivers.
func interleaveLaneTasks(lanes []*receiverLane, due map[*receiverLane][]int) []laneTask {
	var out []laneTask
	for position := 0; ; position++ {
		added := false
		for _, lane := range lanes {
			if position < len(due[lane]) {
				out = append(out, laneTask{lane: lane, chunk: due[lane][position]})
				added = true
			}
		}
		if !added {
			return out
		}
	}
}

// buildLaneTask is publishTask's task for one (chunk, receiver) pair. Only
// ReceiverURL and ReceiverID differ from the stage0 task.
func buildLaneTask(m *manifest.Manifest, secret []byte, lane *receiverLane, chunkIndex, attempt int, senderURL, targetAgent string) protocol.ChunkTask {
	chunk := m.Chunks[chunkIndex]
	task := protocol.ChunkTask{
		TraceID:        fmt.Sprintf("%s-%d-%d-%s", m.SessionID, chunkIndex, attempt, lane.ID),
		FileID:         m.FileID,
		FileVersion:    m.FileVersion,
		SessionID:      m.SessionID,
		ManifestID:     m.ManifestID,
		ManifestDigest: manifest.IdentityDigest(m),
		Attempt:        attempt,
		SenderURL:      senderURL,
		ReceiverURL:    lane.URL,
		ReceiverID:     lane.ID,
		AgentHint:      targetAgent,
		Chunk:          chunk,
	}
	task.AssignmentSignature = transfercrypto.SignAssignment(secret, transfercrypto.AssignmentAuthFields{FileID: task.FileID, FileVersion: task.FileVersion, SessionID: task.SessionID, ChunkIndex: task.Chunk.Index, Attempt: task.Attempt, AssignedAgent: task.AgentHint})
	return task
}

type multiReceiverOptions struct {
	trustSnapshotInterval          time.Duration
	lanes                          []laneSpec
	m                              *manifest.Manifest
	secret                         []byte
	nc                             *nats.Conn
	js                             nats.JetStreamContext
	useJetStream                   bool
	recorder                       *transfermetrics.Recorder
	newState                       func() *scheduler.State
	checkpointPath                 string
	resume                         bool
	resumeRetention                time.Duration
	maxAttempts                    int
	maxInFlightPerAgent            int
	maxInFlightPerAgentExplicit    bool
	leaseTimeout                   time.Duration
	leaseTimeoutExplicit           bool
	trustedInventory               *scheduler.TrustedInventory
	inventorySecret                []byte
	inventoryPath                  string
	inventoryReloadInterval        time.Duration
	statusClient                   *http.Client
	mode                           string
	agentPublicKeyring             *identity.Keyring
	agentPublicKeyringPath         string
	agentKeyringReloadInterval     time.Duration
	agentReplay                    *identity.ReplayVerifier
	requireAgentSignatures         bool
	capabilityIssuer               *capability.Issuer
	capabilityVerifier             *capability.Verifier
	requireCapabilities            bool
	heartbeatKeyring               map[string][]byte
	requireAuthenticatedHeartbeats bool
	agentHeartbeatTTL              time.Duration
	initialAgentWait               time.Duration
	tick                           time.Duration
	maxInFlight                    int
	maxInFlightPerLane             int
	senderURL                      string
	strictTargeting                bool
	unreachableTimeout             time.Duration
	probeInterval                  time.Duration
	finalConfirmTimeout            time.Duration
	// Opt-in, off by default (multi_f2.go).
	checkpointMinInterval   time.Duration
	dispatchSaturationBreak bool
}

// runMultiReceiver drives every Receiver lane to its own terminal outcome and
// returns the process exit code: 0 only if every lane verified its file.
func runMultiReceiver(o multiReceiverOptions) int {
	m := o.m
	if o.probeInterval <= 0 {
		o.probeInterval = defaultLaneProbeInterval
	}
	applyMultiOptimizationFlags(&o)
	lanes := newReceiverLanes(o.lanes, o.newState, o.checkpointPath)
	byID := make(map[string]*receiverLane, len(lanes))
	for _, lane := range lanes {
		byID[lane.ID] = lane
		lane.Checkpoint = scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(m), Lifecycle: "active", ExpiresAt: time.Now().UTC().Add(o.resumeRetention), AuthKey: o.secret}
	}
	if o.resume {
		resumeLanes(o, lanes)
	}
	primary := lanes[0].State
	for _, lane := range lanes {
		lane.State.Inventory = o.trustedInventory
		lane.State.ConfigurePlacement(m)
		for index, chunk := range m.Chunks {
			lane.State.Chunks[index].ExpectedSize = chunk.Size
		}
		if err := lane.State.SetPolicy(schedulerPolicyForMode(o.mode)); err != nil {
			log.Fatal(err)
		}
		lane.State.EvidenceKeyring = o.agentPublicKeyring
		if err := lane.State.ValidateEvidencePath(m, o.requireAgentSignatures); err != nil {
			log.Fatal(err)
		}
	}
	persist := func(lane *receiverLane) {
		if lane.State.TerminalCount() == m.TotalChunks && lane.Status == laneStatusVerified {
			lane.Checkpoint.Lifecycle = "completed"
		}
		if err := scheduler.SaveCheckpointWithMetadata(lane.CheckpointPath, m.FileID, m.SessionID, lane.State, lane.Checkpoint); err != nil {
			log.Fatal(err)
		}
	}
	// Per-event saves (timeouts, assignments, results) go through the optional
	// throttle; lane-final and exit saves keep calling persist directly.
	checkpoints := newLaneCheckpointer(o.checkpointMinInterval, m.TotalChunks, persist)
	persistEvent := func(lane *receiverLane) { checkpoints.persist(lane, time.Now()) }
	emitLane := func(lane *receiverLane, event transfermetrics.Event) {
		if event.Metrics == nil {
			event.Metrics = map[string]any{}
		}
		event.Metrics["receiver_id"] = lane.ID
		_ = o.recorder.Emit(event)
	}
	ids := make([]string, 0, len(lanes))
	for _, lane := range lanes {
		ids = append(ids, lane.ID)
	}
	_ = o.recorder.Emit(transfermetrics.Event{Type: "multi_receiver_session", SessionID: m.SessionID, Status: "active", Metrics: map[string]any{"receivers": ids, "manifest_recipients": m.Recipients, "manifest_digest": manifest.IdentityDigest(m), "resume": o.resume}})
	log.Printf("MULTI_RECEIVER session=%s receivers=%s mode=%s policy=%s", m.SessionID, strings.Join(ids, ","), o.mode, primary.Policy)
	log.Printf("MULTI_RECEIVER_OPTIONS checkpoint_min_interval=%s dispatch_saturation_break=%t", o.checkpointMinInterval, o.dispatchSaturationBreak)
	if !primary.IsProvenancePolicy() {
		log.Print("WARNING: legacy attribution active; receipt rejection does not establish Agent content provenance.")
	}

	probeContext, stopProbes := context.WithCancel(context.Background())
	probeResults := make(chan laneProbeResult, len(lanes)*2)
	probes := make(map[string]*laneProbeWorker, len(lanes))
	var probeWorkers sync.WaitGroup
	defer func() {
		stopProbes()
		probeWorkers.Wait()
	}()
	for _, lane := range lanes {
		if !lane.done() {
			worker := newLaneProbeWorker(probeContext, lane.ID, lane.URL, m.SessionID, o.statusClient, o.probeInterval, probeResults)
			probes[lane.ID] = worker
			probeWorkers.Add(1)
			go func() {
				defer probeWorkers.Done()
				worker.run()
			}()
		}
	}
	applyProbe := func(result laneProbeResult) {
		lane := byID[result.LaneID]
		if lane != nil {
			wasPaused := lane.paused()
			if applyLaneProbeResult(o, lane, result, emitLane) {
				emitLaneObservation(o, lane, wasPaused, emitLane)
				if lane.done() {
					persist(lane)
					probes[lane.ID].cancel()
				}
				if lane.cachedLeasesValid {
					lane.cacheActiveLeases()
				}
			}
		}
	}
	drainProbes := func() {
		for {
			select {
			case result := <-probeResults:
				applyProbe(result)
			default:
				return
			}
		}
	}
	var trustTick <-chan time.Time
	if o.trustSnapshotInterval > 0 {
		ticker := time.NewTicker(o.trustSnapshotInterval)
		defer ticker.Stop()
		trustTick = ticker.C
		emitTrustObservations(o, primary)
		defer emitTrustObservations(o, primary)
	}
	agentKeyringChanges := make(chan reload.FileChange, 8)
	inventoryChanges := make(chan reload.FileChange, 8)
	reloadContext, stopReload := context.WithCancel(context.Background())
	defer stopReload()
	if o.agentPublicKeyring != nil && o.agentKeyringReloadInterval > 0 {
		go reload.WatchFile(reloadContext, o.agentPublicKeyringPath, o.agentKeyringReloadInterval, agentKeyringChanges)
	}
	if o.trustedInventory != nil && o.inventoryReloadInterval > 0 {
		go reload.WatchFile(reloadContext, o.inventoryPath, o.inventoryReloadInterval, inventoryChanges)
	}

	results := make(chan protocol.ChunkResult, m.TotalChunks*len(lanes)*2)
	heartbeats := make(chan protocol.AgentHeartbeat, 32)
	resultHandler := func(msg *nats.Msg) {
		result, ok := decodeLaneResult(o, msg)
		if ok {
			results <- result
		}
		if o.useJetStream {
			if ok {
				_ = msg.AckSync()
			} else {
				_ = msg.Ack()
			}
		}
	}
	var sub *nats.Subscription
	var err error
	if o.useJetStream {
		durable := "coordinator-results-" + protocol.SanitizeAgentID(m.SessionID)
		sub, err = o.js.Subscribe(protocol.SubjectChunkResults, resultHandler, nats.Durable(durable), nats.ManualAck(), nats.AckExplicit(), nats.DeliverNew())
	} else {
		sub, err = o.nc.Subscribe(protocol.SubjectChunkResults, resultHandler)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer sub.Unsubscribe()
	heartbeatSub, err := o.nc.Subscribe(protocol.SubjectAgentHeartbeat, func(msg *nats.Msg) {
		if heartbeat, ok := decodeLaneHeartbeat(o, msg); ok {
			heartbeats <- heartbeat
		}
	})
	if err != nil {
		log.Fatal(err)
	}
	defer heartbeatSub.Unsubscribe()
	if err := o.nc.Flush(); err != nil {
		log.Fatal(err)
	}
	if modeUsesTargeting(o.mode) {
		// Heartbeats are registered once into the shared ledger (lane 0) so
		// the EWMA forecast is updated exactly as in a single-receiver run.
		waitForInitialHeartbeat(heartbeats, primary, o.initialAgentWait)
	}

	ticker := time.NewTicker(o.tick)
	defer ticker.Stop()
	var lastSchedulerWait time.Time
	for !allLanesDone(lanes) {
		drainProbes()
		now := time.Now()
		drainLaneKeyringReloads(agentKeyringChanges, o.agentPublicKeyring, lanes, o.recorder)
		drainInventoryReloads(inventoryChanges, primary, o.inventorySecret, o.recorder)
		for _, lane := range lanes[1:] {
			lane.State.Inventory = primary.Inventory
		}
		enforceExpiredLaneAgentKeys(o.agentPublicKeyring, lanes, now, o.recorder)
		drainHeartbeats(heartbeats, primary)
		due := make(map[*receiverLane][]int, len(lanes))
		for _, lane := range lanes {
			if lane.done() {
				continue
			}
			if since := lane.unreachableSince.Load(); since != 0 && o.unreachableTimeout > 0 && now.Sub(time.Unix(0, since)) >= o.unreachableTimeout {
				failLane(lane, "receiver_unreachable")
				log.Printf("LANE_FAILED receiver=%s reason=receiver_unreachable for>=%s", lane.ID, o.unreachableTimeout)
				emitLane(lane, transfermetrics.Event{Type: "receiver_lane_final", SessionID: m.SessionID, Status: laneStatusFailed, Reason: lane.Reason})
				persist(lane)
				probes[lane.ID].cancel()
				continue
			}
			if lane.State.TerminalCount() == m.TotalChunks {
				if lane.finalProbeGeneration == 0 {
					// Require a probe that starts after the terminal transition;
					// a status response already in flight may predate the final write.
					lane.probeGeneration++
					lane.finalProbeGeneration = lane.probeGeneration
					lane.finalDeadline = now.Add(finalConfirmBudget(o))
					probes[lane.ID].request(lane.probeGeneration)
				} else if now.After(lane.finalDeadline) {
					finalizeLane(o, lane, receiver.SessionStatus{}, fmt.Errorf("no confirmed final status within %s", finalConfirmBudget(o)), emitLane)
					persist(lane)
					probes[lane.ID].cancel()
				}
				continue
			}
			quarantinedBefore := quarantinedAgents(lane.State)
			var expired []transfermetrics.Event
			for _, chunk := range lane.State.Chunks {
				if chunk.State == scheduler.StateInProgress && !now.Before(chunk.LeaseDeadline) {
					expired = append(expired, transfermetrics.Event{Type: "timeout", SessionID: m.SessionID, ChunkIndex: chunk.Index, Attempt: chunk.Attempt, AgentID: chunk.AssignedAgent, Status: "requeued", Reason: "lease_timeout", Bytes: chunk.ExpectedSize})
				}
			}
			dueTasks := lane.State.DueTasks(now)
			if m.StorageProfile == manifest.StorageProfileErasureCoded {
				dueTasks = selectErasureDueTasks(m, lane.State, dueTasks)
			}
			for _, event := range expired {
				emitLane(lane, event)
			}
			if len(expired) > 0 {
				persistEvent(lane)
			}
			logNewQuarantines(lane.State, quarantinedBefore, "scheduler_update")
			if !lane.probeReady || lane.paused() {
				continue
			}
			sort.Ints(dueTasks)
			due[lane] = dueTasks
		}
		publishDueLaneTasks(o, lanes, due, now, &lastSchedulerWait, drainProbes, persistEvent, emitLane)

		select {
		case <-trustTick:
			emitTrustObservations(o, primary)
		case result := <-probeResults:
			applyProbe(result)
		case change := <-agentKeyringChanges:
			applyLaneKeyringReload(change, o.agentPublicKeyring, lanes, o.recorder)
		case change := <-inventoryChanges:
			applyInventoryReload(change, primary, o.inventorySecret, o.recorder)
		case heartbeat := <-heartbeats:
			registerHeartbeat(primary, heartbeat)
		case result := <-results:
			lane, reason := routeLaneResult(byID, result)
			if lane == nil {
				log.Printf("UNROUTED result chunk=%d agent=%s receiver_id=%q reason=%s", result.ChunkIndex, result.AgentID, result.ReceiverID, reason)
				_ = o.recorder.Emit(transfermetrics.Event{Type: "unrouted_result", SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "ignored", Reason: reason, Metrics: map[string]any{"receiver_id": result.ReceiverID}})
				continue
			}
			applyLaneResult(o, lane, result, emitLane)
			persistEvent(lane)
			if lane.done() {
				probes[lane.ID].cancel()
			}
			if result.Status == protocol.ResultFailed {
				// Request the earliest rate-limited probe without waiting for
				// HTTP. The Failed result above retains its existing semantics.
				probes[lane.ID].request(lane.probeGeneration)
			}
		case <-ticker.C:
		}
	}

	allVerified := true
	for _, lane := range lanes {
		persist(lane)
		completed, rejected, failed := lane.State.Counts()
		log.Printf("LANE_SUMMARY receiver=%s status=%s reason=%s total=%d completed=%d rejected=%d failed=%d stale=%d timeouts=%d requeues=%d blake3=%s",
			lane.ID, lane.Status, lane.Reason, m.TotalChunks, completed, rejected, failed, lane.State.StaleResults, lane.State.Timeouts, lane.State.Requeues, lane.FinalHash)
		if lane.Status != laneStatusVerified {
			allVerified = false
		}
	}
	agentIDs := make([]string, 0, len(primary.Agents))
	for agentID := range primary.Agents {
		agentIDs = append(agentIDs, agentID)
	}
	sort.Strings(agentIDs)
	for _, agentID := range agentIDs {
		stats := primary.Agents[agentID]
		log.Printf("agent summary agent=%s state=%s assigned=%d completed=%d rejected=%d failed=%d timeout=%d stale=%d quarantined=%t security_trust=%.3f operational_reliability=%.3f performance_score=%.3f",
			agentID, stats.AgentState, stats.Assigned, stats.Completed, stats.Rejected, stats.Failed, stats.Timeout, stats.Stale, stats.Quarantined, stats.SecurityTrust, stats.OperationalReliability, stats.PerformanceScore)
	}
	verified := 0
	for _, lane := range lanes {
		if lane.Status == laneStatusVerified {
			verified++
		}
	}
	_ = o.recorder.Emit(transfermetrics.Event{Type: "multi_receiver_final", SessionID: m.SessionID, Status: map[bool]string{true: "verified", false: "partial"}[allVerified], Metrics: map[string]any{"receivers": len(lanes), "verified_receivers": verified}})
	if !allVerified {
		log.Printf("MULTI_RECEIVER_FINAL session=%s verified=%d/%d", m.SessionID, verified, len(lanes))
		return 1
	}
	log.Printf("MULTI_RECEIVER_FINAL_OK session=%s verified=%d/%d", m.SessionID, verified, len(lanes))
	return 0
}

// publishDueLaneTasks publishes round-robin across lanes so one Receiver cannot
// starve the others of Agent capacity. Lease counts are cached for this pass:
// admission is checked for every due chunk, and a full scan each time made the
// pass quadratic in the chunk count. The cache only avoids recounting.
func publishDueLaneTasks(o multiReceiverOptions, lanes []*receiverLane, due map[*receiverLane][]int, now time.Time, lastSchedulerWait *time.Time, drainProbes func(), persist func(*receiverLane), emitLane func(*receiverLane, transfermetrics.Event)) {
	for _, lane := range lanes {
		lane.cacheActiveLeases()
	}
	defer func() {
		for _, lane := range lanes {
			lane.cachedLeasesValid = false
		}
	}()
	items := interleaveLaneTasks(lanes, due)
	for position, item := range items {
		drainProbes()
		if o.maxInFlight > 0 && activeLaneLeases(lanes) >= o.maxInFlight {
			break
		}
		logWait := now.Sub(*lastSchedulerWait) >= time.Second
		published, waited, err := publishLaneTask(o, item.lane, item.chunk, now, logWait, emitLane)
		if err != nil {
			log.Fatal(err)
		}
		if waited && logWait {
			*lastSchedulerWait = now
		}
		if published {
			persist(item.lane)
		}
		if waited && o.dispatchSaturationBreak && dispatchSaturated(item.lane.State) {
			skipSaturatedLaneSelections(o, lanes, items[position+1:], drainProbes)
			return
		}
	}
}

// resumeLanes restores each lane from its own checkpoint and reconciles it
// with its own Receiver. A lane that cannot be reconciled fails alone.
func resumeLanes(o multiReceiverOptions, lanes []*receiverLane) {
	m := o.m
	var ledger map[string]*scheduler.AgentStats
	for _, lane := range lanes {
		if lane.CheckpointPath == "" {
			log.Fatal("-resume requires -checkpoint")
		}
		state, err := scheduler.LoadCheckpointWithMetadata(lane.CheckpointPath, m.FileID, m.SessionID, scheduler.CheckpointMetadata{ManifestDigest: manifest.IdentityDigest(m), AuthKey: o.secret})
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("LANE_RESUME receiver=%s checkpoint=missing starting_fresh=true", lane.ID)
		} else if err != nil {
			failLane(lane, "checkpoint_invalid")
			log.Printf("LANE_FAILED receiver=%s reason=checkpoint_invalid err=%v", lane.ID, err)
			continue
		} else {
			if err := validateCheckpointChunkSet(state, m.TotalChunks); err != nil {
				failLane(lane, "checkpoint_chunk_set_mismatch")
				continue
			}
			if err := applyAgentConcurrencyOverride(&state.Config, o.maxInFlightPerAgent, o.maxInFlightPerAgentExplicit); err != nil {
				log.Fatal(err)
			}
			if o.leaseTimeoutExplicit {
				state.LeaseTimeout = o.leaseTimeout
			}
			lane.State = state
			if ledger == nil {
				ledger = state.Agents
			}
		}
		recovered, statusErr := fetchReceiverStatus(o.statusClient, lane.URL, m.SessionID)
		if statusErr != nil {
			failLane(lane, "receiver_resume_unreachable")
			log.Printf("LANE_FAILED receiver=%s reason=receiver_resume_unreachable err=%v", lane.ID, statusErr)
			continue
		}
		validStatus := transfercrypto.VerifyStatusSignature(o.secret, recovered.AuthFields(), recovered.Signature)
		if !validStatus || recovered.SessionID != m.SessionID || recovered.ManifestDigest != manifest.IdentityDigest(m) || recovered.TotalChunks != m.TotalChunks || recovered.ExpectedFinalFileHash != m.FinalFileHash || recovered.Lifecycle == "expired" || recovered.ExpiresAt.IsZero() || time.Now().After(recovered.ExpiresAt) {
			failLane(lane, "receiver_resume_status_invalid")
			continue
		}
		reconciled := recovered.VerifiedChunks
		if recovered.Version >= 3 {
			reconciled = recovered.SatisfiedChunks
		}
		if err := lane.State.ReconcileReceiverSnapshot(reconciled, time.Now().UTC()); err != nil {
			failLane(lane, "receiver_resume_reconcile_failed")
			continue
		}
		if err := lane.State.GrantResumeAttempts(o.maxAttempts); err != nil {
			log.Fatal(err)
		}
		lane.Checkpoint.ExpiresAt = recovered.ExpiresAt
		log.Printf("LANE_RESUME receiver=%s completed=%d receiver_verified=%d", lane.ID, lane.State.TerminalCount(), len(reconciled))
		_ = o.recorder.Emit(transfermetrics.Event{Type: "session_resumed", SessionID: m.SessionID, Status: recovered.Lifecycle, Metrics: map[string]any{"receiver_id": lane.ID, "verified_chunks": len(reconciled)}})
	}
	// Each lane checkpoint stores a snapshot of the one shared ledger; the
	// first restored snapshot becomes the shared ledger again.
	if ledger != nil {
		lanes[0].State.Agents = ledger
	}
	shareAgentLedger(lanes)
}

type laneProbeResult struct {
	LaneID     string
	SessionID  string
	Generation uint64
	Sequence   uint64
	StartedAt  time.Time
	FinishedAt time.Time
	Status     receiver.SessionStatus
	Err        error
}

// One worker owns each lane's HTTP requests. A full request channel coalesces
// requests instead of spawning another probe or blocking the coordinator.
type laneProbeWorker struct {
	ctx       context.Context
	cancel    context.CancelFunc
	laneID    string
	url       string
	sessionID string
	client    *http.Client
	interval  time.Duration
	requests  chan uint64
	results   chan<- laneProbeResult
}

func newLaneProbeWorker(ctx context.Context, laneID, receiverURL, sessionID string, client *http.Client, interval time.Duration, results chan<- laneProbeResult) *laneProbeWorker {
	ctx, cancel := context.WithCancel(ctx)
	if interval <= 0 {
		interval = defaultLaneProbeInterval
	}
	return &laneProbeWorker{ctx: ctx, cancel: cancel, laneID: laneID, url: receiverURL, sessionID: sessionID, client: client, interval: interval, requests: make(chan uint64, 1), results: results}
}

func (p *laneProbeWorker) request(generation uint64) {
	select {
	case p.requests <- generation:
		return
	default:
	}
	// The coordinator is the only sender. Keep the newest generation when a
	// final-verification request replaces an already queued health request.
	select {
	case <-p.requests:
	default:
	}
	select {
	case p.requests <- generation:
	default:
	}
}

func (p *laneProbeWorker) run() {
	var generation, sequence uint64
	var lastStarted time.Time
	for {
		if !lastStarted.IsZero() {
			timer := time.NewTimer(time.Until(lastStarted.Add(p.interval)))
		wait:
			for {
				select {
				case <-p.ctx.Done():
					timer.Stop()
					return
				case requested := <-p.requests:
					if requested > generation {
						generation = requested
					}
				case <-timer.C:
					break wait
				}
			}
		}
		if p.ctx.Err() != nil {
			return
		}
		// Requests queued during an HTTP call are consumed before the next one.
		select {
		case requested := <-p.requests:
			if requested > generation {
				generation = requested
			}
		default:
		}
		sequence++
		lastStarted = time.Now()
		status, err := fetchLaneStatus(p.ctx, p.client, p.url, p.sessionID)
		result := laneProbeResult{LaneID: p.laneID, SessionID: p.sessionID, Generation: generation, Sequence: sequence, StartedAt: lastStarted, FinishedAt: time.Now(), Status: status, Err: err}
		select {
		case <-p.ctx.Done():
			return
		case p.results <- result:
		}
	}
}

// The single-receiver client helper remains unchanged. This multi-receiver
// helper adds cancellation so shutdown does not wait for an HTTP timeout.
func fetchLaneStatus(ctx context.Context, client *http.Client, receiverURL, sessionID string) (receiver.SessionStatus, error) {
	endpoint, err := url.Parse(receiverURL)
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	endpoint.Path = "/status"
	query := endpoint.Query()
	query.Set("session_id", sessionID)
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return receiver.SessionStatus{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return receiver.SessionStatus{}, fmt.Errorf("receiver status returned HTTP %d", response.StatusCode)
	}
	var status receiver.SessionStatus
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		return receiver.SessionStatus{}, err
	}
	return status, nil
}

// All lane mutations, including pause/resume and final verification, happen
// in the main loop. Late results from another lane/session/generation are inert.
func applyLaneProbeResult(o multiReceiverOptions, lane *receiverLane, result laneProbeResult, emitLane func(*receiverLane, transfermetrics.Event)) bool {
	if lane.done() || result.LaneID != lane.ID || result.SessionID != o.m.SessionID || result.Generation != lane.probeGeneration || result.Sequence <= lane.lastProbeSequence {
		return false
	}
	lane.lastProbeSequence = result.Sequence
	lane.probeReady = true
	if result.Err != nil {
		if lane.unreachableSince.CompareAndSwap(0, result.FinishedAt.UnixNano()) {
			log.Printf("LANE_PAUSED receiver=%s reason=status_probe_failed err=%v", lane.ID, result.Err)
		}
	} else if lane.unreachableSince.Swap(0) != 0 {
		log.Printf("LANE_RESUMED receiver=%s reason=status_probe_ok", lane.ID)
	}
	if lane.finalProbeGeneration != 0 && result.Generation == lane.finalProbeGeneration && !finalConfirmPending(o, lane, result) {
		finalizeLane(o, lane, result.Status, result.Err, emitLane)
	}
	return true
}

// finalConfirmPending reports whether a final probe gives no answer yet. A failed
// request stays pending and a signed "finalizing" status is awaited; both remain
// bounded by the unreachable timeout and finalDeadline, which fail the lane
// closed. A lane with failed chunks cannot verify, so it never waits.
func finalConfirmPending(o multiReceiverOptions, lane *receiverLane, result laneProbeResult) bool {
	if _, _, failed := lane.State.Counts(); failed > 0 {
		return false
	}
	if result.Err != nil {
		return true
	}
	if result.Status.Lifecycle != receiverLifecycleFinalizing || !transfercrypto.VerifyStatusSignature(o.secret, result.Status.AuthFields(), result.Status.Signature) {
		return false
	}
	if !lane.finalizingLogged {
		lane.finalizingLogged = true
		log.Printf("LANE_FINALIZING receiver=%s session=%s deadline=%s", lane.ID, o.m.SessionID, lane.finalDeadline.Format(time.RFC3339))
	}
	return true
}

func finalizeLane(o multiReceiverOptions, lane *receiverLane, finalStatus receiver.SessionStatus, finalErr error, emitLane func(*receiverLane, transfermetrics.Event)) {
	m := o.m
	if err := lane.State.ValidateInvariants(m); err != nil {
		failLaneInvariant(o, lane, "before_final_verification", err, emitLane)
		return
	}
	statusSignatureValid := finalErr == nil && transfercrypto.VerifyStatusSignature(o.secret, finalStatus.AuthFields(), finalStatus.Signature)
	finalVerified := statusSignatureValid && finalStatus.ManifestDigest == manifest.IdentityDigest(m) && finalStatus.FinalFileVerified && finalStatus.ActualFinalFileHash == m.FinalFileHash
	lane.State.FinalFileVerified = finalVerified
	if err := lane.State.ValidateInvariants(m); err != nil {
		failLaneInvariant(o, lane, "after_final_verification", err, emitLane)
		return
	}
	if finalVerified {
		lane.Status = laneStatusVerified
		lane.FinalHash = finalStatus.ActualFinalFileHash
		log.Printf("LANE_FINAL_VERIFY_OK receiver=%s session=%s blake3=%s", lane.ID, m.SessionID, lane.FinalHash)
		emitLane(lane, transfermetrics.Event{Type: "receiver_lane_final", SessionID: m.SessionID, Status: laneStatusVerified, Bytes: m.TotalFileSize, Metrics: map[string]any{"blake3": lane.FinalHash}})
		return
	}
	lane.Status = laneStatusFailed
	lane.Reason = "final_verification_failed"
	if _, _, failed := lane.State.Counts(); failed > 0 {
		lane.Reason = "chunks_exhausted_attempts"
	}
	log.Printf("LANE_FINAL_VERIFY_FAILED receiver=%s session=%s reason=%s actual=%s err=%v", lane.ID, m.SessionID, lane.Reason, finalStatus.ActualFinalFileHash, finalErr)
	emitLane(lane, transfermetrics.Event{Type: "receiver_lane_final", SessionID: m.SessionID, Status: laneStatusFailed, Reason: lane.Reason})
}

// A bad lane snapshot must not terminate the coordinator process or promote
// late receipts. Preserve the diagnostic before clearing the invalid final
// flag; the normal probe-result owner persists this lane's failed checkpoint
// and lets the other lanes finish.
func failLaneInvariant(o multiReceiverOptions, lane *receiverLane, stage string, invariantErr error, emitLane func(*receiverLane, transfermetrics.Event)) {
	observedFinal := lane.State.FinalFileVerified
	completed, rejected, failed := lane.State.Counts()
	lane.State.FinalFileVerified = false
	failLane(lane, "runtime_invariant_failed")
	log.Printf("RUNTIME_INVARIANT_FAILED receiver=%s stage=%s reason=runtime_invariant_failed err=%v observed_final_file_verified=%t", lane.ID, stage, invariantErr, observedFinal)
	emitLane(lane, transfermetrics.Event{Type: "receiver_lane_final", SessionID: o.m.SessionID, Status: laneStatusFailed, Reason: lane.Reason,
		Metrics: map[string]any{"invariant_stage": stage, "invariant_error": invariantErr.Error(), "observed_final_file_verified": observedFinal,
			"completed_chunks": completed, "rejected_chunks": rejected, "failed_chunks": failed}})
}

func publishLaneTask(o multiReceiverOptions, lane *receiverLane, chunkIndex int, now time.Time, logWait bool, emitLane func(*receiverLane, transfermetrics.Event)) (published, waited bool, err error) {
	if !lanePublicationAllowed(lane, o.maxInFlightPerLane) {
		return false, false, nil
	}
	m, state := o.m, lane.State
	decisionStarted := time.Now()
	targetAgent, reason, targeted := selectPublicationTarget(state, chunkIndex, now, o.agentHeartbeatTTL, o.mode)
	if o.strictTargeting && modeUsesTargeting(o.mode) && (!targeted || reason == "fallback_no_healthy_agent") {
		if logWait {
			log.Printf("WAIT receiver=%s chunk=%d reason=%s strict_targeting=true", lane.ID, chunkIndex, reason)
			emitLane(lane, transfermetrics.Event{Type: "scheduler_wait", SessionID: m.SessionID, ChunkIndex: chunkIndex, Reason: reason, Bytes: m.Chunks[chunkIndex].Size})
		}
		return false, true, nil
	}
	// Recheck immediately before consuming an attempt; the due-work snapshot
	// may have been built before a pause/failure was processed.
	if !lanePublicationAllowed(lane, o.maxInFlightPerLane) {
		return false, false, nil
	}
	attempt, ok := state.MarkPublishedTo(chunkIndex, targetAgent, now)
	if !ok {
		return false, false, nil
	}
	if lane.cachedLeasesValid {
		lane.cachedLeases++
	}
	chunk := m.Chunks[chunkIndex]
	task := buildLaneTask(m, o.secret, lane, chunkIndex, attempt, o.senderURL, targetAgent)
	// The capability assignment ID keeps the stage0 format that Sender and
	// Receiver verify; only the transport message ID is lane-qualified.
	assignmentID := fmt.Sprintf("task:%s:%s:%d:%d", task.FileID, task.SessionID, task.Chunk.Index, task.Attempt)
	messageID := laneMessageID(assignmentID, lane.ID)
	if o.capabilityIssuer != nil && targetAgent != "" {
		stats := state.Agents[targetAgent]
		if stats == nil || stats.AgentKeyID == "" {
			return false, false, fmt.Errorf("target Agent %s has no authenticated key ID for capability", targetAgent)
		}
		profile := m.StorageProfile
		if profile == "" {
			profile = manifest.StorageProfileReplicated
		}
		ctx := capability.Context{AgentID: targetAgent, AgentKeyID: stats.AgentKeyID, SessionID: m.SessionID, ManifestDigest: task.ManifestDigest, StorageProfile: profile, GroupID: chunk.GroupID, ChunkIndex: chunk.Index, ShardIndex: chunk.ShardIndex, ShardRole: chunk.ShardRole, AssignmentID: assignmentID, Attempt: attempt}
		token, issueErr := o.capabilityIssuer.Issue(ctx, []string{capability.OperationFetch, capability.OperationDeliver, capability.OperationPublishResult}, now)
		if issueErr != nil {
			return false, false, issueErr
		}
		task.CapabilityToken = token
	}
	if schedulerPolicyForMode(o.mode) != scheduler.PolicyPerformanceOnly {
		task.AvoidAgents = state.AvoidAgents(chunkIndex)
	}
	data, err := json.Marshal(task)
	if err != nil {
		return false, false, err
	}
	subject := publicationSubject(targetAgent, targeted)
	if err := natsutil.PublishWithID(o.nc, o.js, o.useJetStream, subject, messageID, data); err != nil {
		return false, false, err
	}
	observability.Add("coordinator_assignments_total", 1)
	if err := o.nc.Flush(); err != nil {
		return false, false, err
	}
	log.Printf("ASSIGN receiver=%s chunk=%d attempt=%d target=%s subject=%s avoid=%v reason=%s deadline=%s",
		lane.ID, chunk.Index, attempt, targetAgent, subject, task.AvoidAgents, reason, state.Chunks[chunkIndex].LeaseDeadline.Format(time.RFC3339Nano))
	decision := state.DecisionFor(targetAgent)
	trace := state.LastDecisionTrace
	trace.SelectedAgent = targetAgent
	trace.Reason = reason
	emitLane(lane, transfermetrics.Event{Type: "assignment", TraceID: task.TraceID, FileID: m.FileID, FileVersion: m.FileVersion, AssignmentID: messageID, SessionID: m.SessionID, ChunkIndex: chunk.Index, Attempt: attempt, AgentID: targetAgent, Reason: reason, Bytes: chunk.Size, Metrics: map[string]any{"decision": decision, "causal_trace": trace, "scheduler_decision_us": time.Since(decisionStarted).Microseconds()}})
	return true, false, nil
}

// applyLaneResult applies one routed result with the unchanged scheduler
// logic and records the same audit events as the single-receiver loop.
func applyLaneResult(o multiReceiverOptions, lane *receiverLane, result protocol.ChunkResult, emitLane func(*receiverLane, transfermetrics.Event)) {
	m, state := o.m, lane.State
	wasQuarantined := false
	transitionCount := 0
	if stats := state.Agents[result.AgentID]; stats != nil {
		wasQuarantined = stats.Quarantined
		transitionCount = len(stats.Transitions)
	}
	applyErr := state.ApplyVerifiedResult(result, m, o.secret, time.Now())
	invariantErr := state.ValidateInvariants(m)
	observability.Add("coordinator_results_total", 1)
	eventStatus := string(result.Status)
	eventReason := result.ReceiverReason
	if applyErr != nil {
		eventStatus = "ignored"
		eventReason = applyErr.Error()
		log.Printf("STALE/FAILED result ignored receiver=%s chunk=%d agent=%s attempt=%d err=%v", lane.ID, result.ChunkIndex, result.AgentID, result.Attempt, applyErr)
	} else {
		log.Printf("RESULT receiver=%s status=%s chunk=%d agent=%s attempt=%d receipt=verified", lane.ID, result.Status, result.ChunkIndex, result.AgentID, result.Attempt)
	}
	var resultBytes int64
	if result.ChunkIndex >= 0 && result.ChunkIndex < len(m.Chunks) {
		resultBytes = m.Chunks[result.ChunkIndex].Size
	}
	assignmentID := laneMessageID(fmt.Sprintf("task:%s:%s:%d:%d", result.FileID, result.SessionID, result.ChunkIndex, result.Attempt), lane.ID)
	receiptID := ""
	if result.Receipt != nil {
		receiptID = fmt.Sprintf("%x", sha256.Sum256([]byte(result.Receipt.Signature)))
	}
	stats := state.Agents[result.AgentID]
	groundTruth := ""
	if stats != nil {
		groundTruth = stats.GroundTruth
	}
	emitLane(lane, transfermetrics.Event{Type: "result", TraceID: result.TraceID, FileID: result.FileID, FileVersion: m.FileVersion, AssignmentID: assignmentID, ReceiptID: receiptID, GroundTruth: groundTruth, SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: eventStatus, Reason: eventReason, DurationMS: result.DurationMS, Bytes: resultBytes})
	if stats != nil && len(stats.Transitions) > transitionCount {
		for _, transition := range stats.Transitions[transitionCount:] {
			emitLane(lane, transfermetrics.Event{Timestamp: transition.Timestamp, Type: "agent_state_transition", TraceID: result.TraceID, FileID: result.FileID, FileVersion: m.FileVersion, AssignmentID: assignmentID, ReceiptID: receiptID, GroundTruth: stats.GroundTruth, SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: string(transition.To), Reason: transition.Reason, Metrics: map[string]any{"from": transition.From, "to": transition.To, "evidence_id": transition.Evidence, "security_trust": stats.SecurityTrust, "operational_reliability": stats.OperationalReliability, "performance_score": stats.PerformanceScore}})
		}
	}
	if stats != nil && !wasQuarantined && stats.Quarantined {
		log.Printf("QUARANTINE agent=%s receiver=%s penalty=%d", result.AgentID, lane.ID, stats.ReliabilityPenalty)
		emitLane(lane, transfermetrics.Event{Type: "quarantine", SessionID: m.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "quarantined", Reason: result.ReceiverReason, Metrics: map[string]any{"penalty": stats.ReliabilityPenalty, "until": stats.QuarantinedUntil}})
	}
	completed, rejected, failed := state.Counts()
	log.Printf("progress receiver=%s completed=%d rejected=%d failed=%d stale=%d timeouts=%d requeues=%d total=%d",
		lane.ID, completed, rejected, failed, state.StaleResults, state.Timeouts, state.Requeues, m.TotalChunks)
	// A violation fails only this lane: the other Receivers' data is unaffected,
	// and the caller persists the corrected snapshot.
	if invariantErr != nil {
		failLaneInvariant(o, lane, "after_result", invariantErr, emitLane)
	}
}

// decodeLaneResult performs the same message checks as the single-receiver
// result handler before a result may reach any lane.
func decodeLaneResult(o multiReceiverOptions, msg *nats.Msg) (protocol.ChunkResult, bool) {
	var result protocol.ChunkResult
	if preflight.IsProbeMessage(msg.Data) {
		return result, false
	}
	if err := json.Unmarshal(msg.Data, &result); err != nil {
		log.Printf("invalid result: %v", err)
		if o.useJetStream {
			payload, _ := json.Marshal(map[string]any{"timestamp": time.Now().UTC(), "reason": "invalid_result_json", "subject": msg.Subject, "payload_sha256": fmt.Sprintf("%x", sha256.Sum256(msg.Data)), "payload_bytes": len(msg.Data)})
			_ = natsutil.PublishWithID(o.nc, o.js, true, protocol.SubjectDeadLetter, fmt.Sprintf("dlq:result:%d", time.Now().UnixNano()), payload)
		}
		return result, false
	}
	if result.SessionID != o.m.SessionID || result.FileID != o.m.FileID {
		return result, false
	}
	if err := verifyAgentResultIdentity(o.agentPublicKeyring, o.agentReplay, result, o.m, o.requireAgentSignatures, time.Now().UTC()); err != nil {
		log.Printf("rejected Agent result identity agent=%s chunk=%d reason=%v", result.AgentID, result.ChunkIndex, err)
		_ = o.recorder.Emit(transfermetrics.Event{Type: "agent_identity_rejection", SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "rejected", Reason: err.Error(), Metrics: map[string]any{"receiver_id": result.ReceiverID}})
		return result, false
	}
	if err := verifyResultCapability(o.capabilityVerifier, result, o.m, o.requireCapabilities, time.Now().UTC()); err != nil {
		log.Printf("rejected Agent result capability agent=%s chunk=%d reason=%v", result.AgentID, result.ChunkIndex, err)
		_ = o.recorder.Emit(transfermetrics.Event{Type: "capability_rejection", SessionID: result.SessionID, ChunkIndex: result.ChunkIndex, Attempt: result.Attempt, AgentID: result.AgentID, Status: "rejected", Reason: err.Error(), Metrics: map[string]any{"receiver_id": result.ReceiverID}})
		return result, false
	}
	return result, true
}

// decodeLaneHeartbeat mirrors the single-receiver heartbeat checks.
func decodeLaneHeartbeat(o multiReceiverOptions, msg *nats.Msg) (protocol.AgentHeartbeat, bool) {
	var heartbeat protocol.AgentHeartbeat
	if err := json.Unmarshal(msg.Data, &heartbeat); err != nil {
		log.Printf("invalid heartbeat: %v", err)
		return heartbeat, false
	}
	if err := verifyAgentHeartbeatIdentity(o.agentPublicKeyring, o.agentReplay, heartbeat, o.requireAgentSignatures, time.Now().UTC()); err != nil {
		log.Printf("rejected heartbeat agent=%s reason=%v", heartbeat.AgentID, err)
		return heartbeat, false
	}
	key, known := o.heartbeatKeyring[heartbeat.AgentID]
	if known && !transfercrypto.VerifyHeartbeat(key, heartbeat) {
		log.Printf("rejected heartbeat agent=%s reason=invalid_signature", heartbeat.AgentID)
		return heartbeat, false
	}
	if o.requireAuthenticatedHeartbeats && (!known || !transfercrypto.VerifyHeartbeat(key, heartbeat)) {
		log.Printf("rejected heartbeat agent=%s reason=authentication_required", heartbeat.AgentID)
		return heartbeat, false
	}
	if heartbeat.Timestamp.IsZero() || time.Since(heartbeat.Timestamp) > 2*o.agentHeartbeatTTL || time.Until(heartbeat.Timestamp) > o.agentHeartbeatTTL {
		log.Printf("rejected heartbeat agent=%s reason=timestamp_out_of_window", heartbeat.AgentID)
		return heartbeat, false
	}
	return heartbeat, true
}

func drainLaneKeyringReloads(changes <-chan reload.FileChange, ring *identity.Keyring, lanes []*receiverLane, recorder *transfermetrics.Recorder) {
	for {
		select {
		case change := <-changes:
			applyLaneKeyringReload(change, ring, lanes, recorder)
		default:
			return
		}
	}
}

// applyLaneKeyringReload applies the stage0 keyring reload to the shared
// ledger and releases a revoked Agent's leases in every lane.
func applyLaneKeyringReload(change reload.FileChange, ring *identity.Keyring, lanes []*receiverLane, recorder *transfermetrics.Recorder) {
	before := make(map[string]bool)
	for agentID, stats := range lanes[0].State.Agents {
		before[agentID] = stats.Revoked
	}
	applyAgentKeyringReload(change, ring, lanes[0].State, recorder)
	for agentID, stats := range lanes[0].State.Agents {
		if stats.Revoked && !before[agentID] {
			for _, lane := range lanes[1:] {
				lane.State.RevokeAgent(agentID, time.Now().UTC())
			}
		}
	}
}

func enforceExpiredLaneAgentKeys(ring *identity.Keyring, lanes []*receiverLane, now time.Time, recorder *transfermetrics.Recorder) {
	if ring == nil {
		return
	}
	before := make(map[string]bool)
	for agentID, stats := range lanes[0].State.Agents {
		before[agentID] = stats.Revoked
	}
	enforceExpiredAgentKeys(ring, lanes[0].State, now, recorder)
	for agentID, stats := range lanes[0].State.Agents {
		if stats.Revoked && !before[agentID] {
			for _, lane := range lanes[1:] {
				lane.State.RevokeAgent(agentID, now)
			}
		}
	}
}
