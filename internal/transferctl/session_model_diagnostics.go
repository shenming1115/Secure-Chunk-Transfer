package transferctl

import (
	"sort"
	"strings"
	"time"
)

// The list is returned even when no rule triggers, so an empty hint list does
// not imply that diagnostics were skipped. These rules never affect execution.
func sessionDiagnosticRules() []SessionDiagnosticRule {
	return []SessionDiagnosticRule{
		{Code: "receiver_write_failed", Description: "At least 10 write_failed results in one lane."},
		{Code: "matching_failure_boundary", Description: "Two or more lanes start repeated write_failed results at the same positive completed-chunk count."},
		{Code: "failure_before_fault", Description: "A lane has failure evidence before the recorded fault injection starts."},
		{Code: "concentrated_expiry", Description: "At least three lease expiries or stale results concentrate on an agent or within a ten-second window."},
		{Code: "prolonged_deprioritization", Description: "An agent remains deprioritized for at least 30 seconds without an observed quarantine."},
	}
}

// These are observational rules, not fault attribution or scheduler evidence.
// Every hint includes an event sequence so an operator can inspect its basis.
func sessionDiagnose(s SessionSnapshot) []SessionDiagnostic {
	out := []SessionDiagnostic{}
	writeCounts := map[string]int{}
	firstWrite := map[string]int{}
	boundaries := map[string]int{}
	completed := map[string]map[int]bool{}
	firstFailure := map[string]SessionEvent{}
	expiries := map[string][]SessionEvent{}
	allExpiries := []SessionEvent{}
	deprioritized := map[string]SessionEvent{}
	quarantined := map[string]bool{}
	end := s.EndedAt
	for _, e := range s.Events {
		if e.Timestamp.After(end) {
			end = e.Timestamp
		}
		if completed[e.LaneID] == nil {
			completed[e.LaneID] = map[int]bool{}
		}
		if e.Type == "result" && e.Status == "completed" && e.ChunkIndex != nil {
			completed[e.LaneID][*e.ChunkIndex] = true
		}
		if e.Type == "result" && e.Reason == "write_failed" {
			writeCounts[e.LaneID]++
			if firstWrite[e.LaneID] == 0 {
				firstWrite[e.LaneID] = e.Sequence
				boundaries[e.LaneID] = len(completed[e.LaneID])
			}
		}
		if e.LaneID != "" && (e.Type == "result" && (e.Status == "failed" || e.Status == "rejected") || e.Type == "receiver_lane_final" && e.Status == "failed") {
			if _, ok := firstFailure[e.LaneID]; !ok {
				firstFailure[e.LaneID] = e
			}
		}
		if e.Expired && e.AgentID != "" {
			expiries[e.AgentID] = append(expiries[e.AgentID], e)
			allExpiries = append(allExpiries, e)
		}
		if e.Type == "agent_state_transition" {
			if e.Status == "deprioritized" {
				deprioritized[e.AgentID] = e
			} else {
				delete(deprioritized, e.AgentID)
			}
		}
		if e.Type == "quarantine" || e.Type == "agent_state_transition" && e.Status == "quarantined" {
			quarantined[e.AgentID] = true
		}
	}
	ids := make([]string, 0, len(writeCounts))
	for id := range writeCounts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	groups := map[int][]string{}
	for _, id := range ids {
		if writeCounts[id] >= 10 {
			out = append(out, SessionDiagnostic{Code: "receiver_write_failed", Message: "Receiver storage or resource rejection may be present. Consider checking the Receiver resource budget.", LaneIDs: []string{id}, Sequence: firstWrite[id]})
			groups[boundaries[id]] = append(groups[boundaries[id]], id)
		}
	}
	counts := make([]int, 0, len(groups))
	for boundary := range groups {
		counts = append(counts, boundary)
	}
	sort.Ints(counts)
	for _, boundary := range counts {
		lanes := groups[boundary]
		if len(lanes) >= 2 && boundary > 0 {
			out = append(out, SessionDiagnostic{Code: "matching_failure_boundary", Message: "A limit that grows with transfer size may explain repeated rejection at the same completed-chunk count. Consider checking resource budgets alongside network evidence.", LaneIDs: lanes, Sequence: firstWrite[lanes[0]]})
		}
	}
	var fault time.Time
	for _, marker := range s.Markers {
		if marker.Type == "fault_started" && (fault.IsZero() || marker.Timestamp.Before(fault)) {
			fault = marker.Timestamp
		}
	}
	if !fault.IsZero() {
		lanes := make([]string, 0, len(firstFailure))
		for id := range firstFailure {
			lanes = append(lanes, id)
		}
		sort.Strings(lanes)
		for _, id := range lanes {
			e := firstFailure[id]
			if e.Timestamp.Before(fault) {
				out = append(out, SessionDiagnostic{Code: "failure_before_fault", Message: "Failure evidence predates fault injection, so an independent cause may be present. Consider inspecting events before the injection.", LaneIDs: []string{id}, Sequence: e.Sequence})
			}
		}
	}
	agentIDs := make([]string, 0, len(expiries))
	totalExpiry := 0
	for id, items := range expiries {
		agentIDs = append(agentIDs, id)
		totalExpiry += len(items)
	}
	sort.Strings(agentIDs)
	for _, id := range agentIDs {
		items := expiries[id]
		if len(items) >= 3 && len(items)*2 >= totalExpiry {
			lanes := []string{}
			seen := map[string]bool{}
			for _, e := range items {
				if e.LaneID != "" && !seen[e.LaneID] {
					lanes = append(lanes, e.LaneID)
					seen[e.LaneID] = true
				}
			}
			sort.Strings(lanes)
			out = append(out, SessionDiagnostic{Code: "concentrated_expiry", Message: "Lease expiries or stale results may concentrate on this agent. Consider comparing upload durations and Receiver state in this interval.", LaneIDs: lanes, AgentID: id, Sequence: items[0].Sequence})
		}
	}
	// A ten-second cluster can span several agents and therefore would not
	// satisfy the per-agent rule. It remains only a request to inspect timing.
	sort.SliceStable(allExpiries, func(i, j int) bool { return allExpiries[i].Timestamp.Before(allExpiries[j].Timestamp) })
	for left, right := 0, 0; right < len(allExpiries); right++ {
		for left < right && allExpiries[right].Timestamp.Sub(allExpiries[left].Timestamp) > 10*time.Second {
			left++
		}
		if right-left+1 >= 3 && (right-left+1)*2 >= totalExpiry {
			seen := map[string]bool{}
			lanes := []string{}
			for _, e := range allExpiries[left : right+1] {
				if e.LaneID != "" && !seen[e.LaneID] {
					seen[e.LaneID] = true
					lanes = append(lanes, e.LaneID)
				}
			}
			sort.Strings(lanes)
			out = append(out, SessionDiagnostic{Code: "concentrated_expiry", Message: "Lease expiries or stale results may concentrate within a ten-second interval. Consider comparing agent and Receiver state during that interval.", LaneIDs: lanes, Sequence: allExpiries[left].Sequence})
			break
		}
	}
	agentIDs = agentIDs[:0]
	for id := range deprioritized {
		agentIDs = append(agentIDs, id)
	}
	sort.Strings(agentIDs)
	for _, id := range agentIDs {
		e := deprioritized[id]
		if !quarantined[id] && end.Sub(e.Timestamp) >= 30*time.Second {
			out = append(out, SessionDiagnostic{Code: "prolonged_deprioritization", Message: "Sustained operational degradation may explain prolonged deprioritization without an observed quarantine. Consider inspecting state transitions and evidence types.", LaneIDs: []string{}, AgentID: id, Sequence: e.Sequence})
		}
	}
	// All rule text is fixed and deliberately tentative, never an attribution.
	for i := range out {
		if !strings.Contains(out[i].Message, "may") || !strings.Contains(out[i].Message, "Consider") {
			panic("session diagnostic must remain tentative")
		}
	}
	return out
}
