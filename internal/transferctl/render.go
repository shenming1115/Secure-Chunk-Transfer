package transferctl

import (
	"encoding/json"
	"fmt"
	"github.com/capstone/secure-transfer/internal/scheduler"
	"sort"
	"strings"
	"time"
)

type View int

const (
	OverviewView View = iota + 1
	AgentsView
	EventsView
	SchedulerView
	EvidenceViewTab
)

type UIState struct {
	EventSelected int
	InspectEvent  bool
	View          View
	Selected      int
	Filter        string
	FilterMode    bool
	Help          bool
}

func Render(snapshot Snapshot, state UIState, width, height int, noColor bool) string {
	if width < 72 {
		width = 72
	}
	if height < 18 {
		height = 18
	}
	if state.View < 1 || state.View > 5 {
		state.View = OverviewView
	}
	var b strings.Builder
	status := strings.ToUpper(string(snapshot.State))
	if !noColor {
		color := "\x1b[31m"
		if snapshot.State == Connected {
			color = "\x1b[32m"
		} else if snapshot.State == Stale {
			color = "\x1b[33m"
		}
		status = color + status + "\x1b[0m"
	}
	fmt.Fprintf(&b, "[%s / %s] Secure Chunk Verification Monitor  session=%s  updated=%s\n", blank(snapshot.Mode), status, ShortID(snapshot.SessionID), snapshot.GeneratedAt.Local().Format("15:04:05"))
	b.WriteString(" 1 Overview | 2 Agents | 3 Events | 4 Scheduler | 5 Evidence\n")
	b.WriteString(strings.Repeat("─", min(width, 120)) + "\n")
	if state.Help {
		renderHelp(&b)
	} else {
		switch state.View {
		case OverviewView:
			renderOverview(&b, snapshot)
		case AgentsView:
			renderAgents(&b, snapshot)
		case EventsView:
			renderEvents(&b, snapshot, state, height)
		case SchedulerView:
			if state.InspectEvent {
				events := filteredEvents(snapshot.Events, state.Filter)
				snapshot.Trace = scheduler.CausalDecisionTrace{}
				if state.EventSelected >= 0 && state.EventSelected < len(events) && events[state.EventSelected].Decision != nil {
					snapshot.Trace = *events[state.EventSelected].Decision
				}
			}
			renderScheduler(&b, snapshot)
		case EvidenceViewTab:
			renderEvidence(&b, snapshot, state, height)
		}
	}
	b.WriteString("\nKeys: 1-5 views  ↑/↓ or j/k select  / filter  r refresh  h help  q quit")
	if state.FilterMode {
		fmt.Fprintf(&b, "\nFilter: %s_", state.Filter)
	} else if state.Filter != "" {
		fmt.Fprintf(&b, "  filter=%q", state.Filter)
	}
	return b.String()
}

func renderHelp(b *strings.Builder) {
	b.WriteString("HELP\n\nThis monitor is read-only. Receiver data is accepted only after HMAC and manifest identity verification; audit events require a valid hash chain and MAC.\n")
	b.WriteString("Disconnected sources remain explicit. Checkpoints are local, read-only snapshots without a MAC; use authenticated events or receiver status for final claims. No secret, signature, capability, envelope, payload, or full digest is rendered.\n")
}

func renderOverview(b *strings.Builder, s Snapshot) {
	o := s.Overview
	progress := "N/A (receiver status unavailable)"
	if !s.Sources["receiver"].LastSuccess.IsZero() || (s.Mode == "REPLAY" && o.FinalVerified) {
		progress = fmt.Sprintf("%d/%d (%.1f%%)", o.CompletedChunks, o.TotalChunks, 100*o.Progress)
	}
	fmt.Fprintf(b, "OVERVIEW\n\nLifecycle       %-18s Progress       %s\n", blank(o.Lifecycle), progress)
	manifestVersion := "—"
	if o.ManifestVersion > 0 {
		manifestVersion = fmt.Sprintf("v%d", o.ManifestVersion)
	}
	fmt.Fprintf(b, "Manifest        %-18s Digest         %s\n", manifestVersion, blank(o.DigestAlgorithm))
	fmt.Fprintf(b, "Final BLAKE3    %-18s Policy         %s\n", blank(o.FinalValidation), blank(o.Policy))
	fmt.Fprintf(b, "Evidence        %s  receipt=v%d content-claim=v%d\n", blank(o.EvidenceMode), o.ReceiptProtocol, o.ContentClaimProtocol)
	fmt.Fprintf(b, "Verification    %-18s Storage        %s\n", blank(o.Verification), blank(o.StorageProfile))
	encryption := "N/A"
	if o.ManifestVersion > 0 {
		encryption = fmt.Sprint(o.Encryption)
	}
	fmt.Fprintf(b, "Encryption      %-18s Key envelope   %s\n", encryption, blank(o.KeyEnvelope))
	bytesText := "N/A (manifest required)"
	if o.TotalBytes > 0 && (!s.Sources["receiver"].LastSuccess.IsZero() || (s.Mode == "REPLAY" && o.FinalVerified)) && (o.StorageProfile != "erasure-coded" || o.FinalVerified) {
		bytesText = fmt.Sprintf("%d/%d", o.VerifiedBytes, o.TotalBytes)
	}
	throughput := "N/A"
	if o.ElapsedMS > 0 && o.TotalBytes > 0 && (!s.Sources["receiver"].LastSuccess.IsZero() || (s.Mode == "REPLAY" && o.FinalVerified)) && (o.StorageProfile != "erasure-coded" || o.FinalVerified) {
		throughput = fmt.Sprintf("%.3f Mbit/s", o.ThroughputMbps)
	}
	fmt.Fprintf(b, "Verified bytes  %-24s Audit rate %s\n", bytesText, throughput)
	if s.Sources["events"].LastSuccess.IsZero() {
		b.WriteString("Elapsed/resume  N/A (authenticated events unavailable)\n")
	} else {
		fmt.Fprintf(b, "Audit span      %s  Resume=%t; bytes avoided=N/A (exact restored indices unavailable)\n", time.Duration(o.ElapsedMS)*time.Millisecond, o.Resumed)
	}
	fmt.Fprintf(b, "Network degraded %-17t Diversity degraded %t\n", o.SharedNetwork, o.DegradedDiversity)
	if o.TotalGroups > 0 {
		fmt.Fprintf(b, "Erasure groups  %d/%d reconstructed/satisfied\n", o.CompletedGroups, o.TotalGroups)
	}
	fmt.Fprintf(b, "Chunks          pending=%d  in_progress=%d  rejected=%d  failed=%d\n\n", o.Pending, o.InProgress, o.Rejected, o.Failed)
	b.WriteString("SOURCE HEALTH\n")
	names := make([]string, 0, len(s.Sources))
	for name := range s.Sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		h := s.Sources[name]
		age := "never"
		if !h.LastSuccess.IsZero() {
			age = time.Since(h.LastSuccess).Round(time.Second).String() + " ago"
		}
		fmt.Fprintf(b, "  %-12s %-13s last=%-12s %s\n", name, h.State, age, safeReason(h.Error))
	}
}

func renderAgents(b *strings.Builder, s Snapshot) {
	auth := "unauthenticated local snapshot"
	if s.Overview.CheckpointAuthenticated {
		auth = "MAC authenticated checkpoint"
	}
	fmt.Fprintf(b, "AGENTS — dual trust and capacity (%s)\n\n", auth)
	b.WriteString("AGENT             SCHEDULING     SEC     OPS     PRED    PERF    LOAD   SLOTS  KEY       DOMAIN\n")
	for _, a := range s.Agents {
		fmt.Fprintf(b, "%-17s %-14s %6.3f  %6.3f  %6.3f  %6.3f  %2d/%-3d %-6d %-9s %s\n", a.ID, blank(a.SchedulingStatus), a.SecurityTrust, a.OperationalTrust, a.PredictedReliability, a.PerformanceScore, a.InFlight, a.Capacity, a.AvailableSlots, a.KeyStatus, blank(a.FailureDomain))
		if a.LastReason != "" {
			fmt.Fprintf(b, "  reason: %s\n", trim(a.LastReason, 100))
		}
	}
	if len(s.Agents) == 0 {
		b.WriteString("No local checkpoint agent data available. Checkpoints are not MAC-authenticated.\n")
	}
}

func filteredEvents(events []EventView, filter string) []EventView {
	if strings.TrimSpace(filter) == "" {
		return events
	}
	needle := strings.ToLower(filter)
	out := make([]EventView, 0)
	for _, event := range events {
		data, _ := json.Marshal(event)
		if strings.Contains(strings.ToLower(string(data)), needle) {
			out = append(out, event)
		}
	}
	return out
}

func renderEvents(b *strings.Builder, s Snapshot, state UIState, height int) {
	events := filteredEvents(s.Events, state.Filter)
	b.WriteString("EVENTS — validated bounded audit buffer\n\n")
	if len(events) == 0 {
		b.WriteString("No matching validated events.\n")
		return
	}
	selected := clamp(state.Selected, 0, len(events)-1)
	start := max(0, len(events)-max(4, height-14))
	if selected < start {
		start = selected
	}
	for i := start; i < len(events) && i < start+max(4, height-14); i++ {
		e := events[i]
		marker := " "
		if i == selected {
			marker = ">"
		}
		fmt.Fprintf(b, "%s %s %-11s %-24s agent=%-16s ref=%-15s %s\n", marker, e.Timestamp.Local().Format("15:04:05"), e.Category, trim(e.Type, 24), e.AgentID, e.Reference, trim(first(e.Reason, e.Status), 35))
	}
	e := events[selected]
	fmt.Fprintf(b, "\nDETAIL  type=%s category=%s trace=%s duration=%dms\nreason=%s\n", e.Type, e.Category, blank(e.Trace), e.DurationMS, blank(e.Reason))
	if len(e.Details) > 0 {
		data, _ := json.Marshal(e.Details)
		fmt.Fprintf(b, "safe_metrics=%s\n", data)
	}
}

func renderScheduler(b *strings.Builder, s Snapshot) {
	t := s.Trace
	b.WriteString("SCHEDULER — latest causal decision trace\n\n")
	if t.Timestamp.IsZero() {
		b.WriteString("No replayable causal decision trace available.\n")
		return
	}
	fmt.Fprintf(b, "time=%s  policy=%s  config=%s  chunk=%d  selected=%s\nreason=%s\nnetwork_degraded=%t rate=%.3f  diversity=%t degraded=%t relaxation=%s\n\n", t.Timestamp.Local().Format(time.RFC3339), blank(t.PolicyVersion), blank(t.ConfigDigest), t.ChunkIndex, blank(t.SelectedAgent), blank(t.Reason), t.SharedNetworkDegraded, t.NetworkFailureRate, t.DiversityEnabled, t.DegradedDiversity, blank(t.ConstraintRelaxation))
	b.WriteString("CANDIDATE         ELIGIBLE STATE          SEC    OPS    PERF   CAP    PRED   SCORE  DOMAIN       REASON\n")
	for _, c := range t.Candidates {
		reason := c.Exclusion
		if reason == "" {
			reason = strings.Join(c.ReasonCodes, ",")
		}
		fmt.Fprintf(b, "%-17s %-8t %-14s %.3f  %.3f  %.3f  %.3f  %.3f  %.3f  %-12s %s\n", c.AgentID, c.Eligible, c.State, c.SecurityTrust, c.OperationalReliability, c.PerformanceScore, c.AvailabilityScore, c.PredictionFactor, c.FinalScore, trim(c.FailureDomain, 12), trim(reason, 30))
	}
}

func renderEvidence(b *strings.Builder, s Snapshot, state UIState, height int) {
	b.WriteString("EVIDENCE — classified experiment bundles\n\n")
	rows := s.Evidence
	if state.Filter != "" {
		needle := strings.ToLower(state.Filter)
		rows = nil
		for _, e := range s.Evidence {
			data, _ := json.Marshal(e)
			if strings.Contains(strings.ToLower(string(data)), needle) {
				rows = append(rows, e)
			}
		}
	}
	if len(rows) == 0 {
		b.WriteString("No matching evidence records.\n")
		return
	}
	selected := clamp(state.Selected, 0, len(rows)-1)
	limit := max(3, height-15)
	for i, e := range rows {
		if i >= limit {
			break
		}
		marker := " "
		if i == selected {
			marker = ">"
		}
		fmt.Fprintf(b, "%s %-40s %-38s run=%s mode=%s\n", marker, trim(e.Path, 40), e.Classification, ShortID(e.RunID), e.Mode)
	}
	e := rows[selected]
	fmt.Fprintf(b, "\nDETAIL scenario=%s seed=%d validity=%s evidence=%s\n", blank(e.Scenario), e.Seed, blank(e.Validity), blank(e.EvidenceClass))
	names := make([]string, 0, len(e.Metrics))
	for name := range e.Metrics {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(b, "  %-42s %s\n", name, e.Metrics[name])
	}
	for _, reason := range e.Reasons {
		fmt.Fprintf(b, "  - %s\n", trim(reason, 100))
	}
}

func blank(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
func trim(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:max(1, n-1)]) + "…"
}
func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
