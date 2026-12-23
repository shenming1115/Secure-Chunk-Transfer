package scheduler

import "time"

// AvailabilityAdmits reports whether agentID passes the availability part of
// the scheduler's own admission for chunk index (S2 round-robin modes, review
// A11). It applies, in the same order and with the same definitions, the
// checks SelectAgentForChunkWithAdmission makes before any trust rule:
// registered and not revoked, heartbeat alive within ttl, chunk size within
// the Agent's capability, requested replica held, advertised slots left, and
// in-flight load max(heartbeat in-flight, active assignments) below the
// effective capacity. The trust rules (operational cooldown, quarantine,
// probation, the per-chunk avoid list) are left out on purpose: the
// round-robin modes do not use trust. The exclusion codes are those of
// DecisionTrace. It reads the state and changes nothing.
func (s *State) AvailabilityAdmits(agentID string, index int, chunkSize int64, now time.Time, ttl time.Duration) (bool, string) {
	if ttl <= 0 {
		ttl = DefaultAgentHeartbeatTTL
	}
	stats := s.Agents[agentID]
	switch {
	case stats == nil:
		return false, "not_registered"
	case stats.Revoked:
		return false, "trusted_key_revoked"
	case !stats.Registered:
		return false, "not_registered"
	case !isAgentAlive(stats, now, ttl):
		return false, "heartbeat_expired"
	case chunkSize > 0 && stats.MaxChunkBytes > 0 && chunkSize > stats.MaxChunkBytes:
		return false, "chunk_exceeds_capability"
	case stats.ReplicaInventoryKnown && !stats.ReplicaChunks[index]:
		return false, "requested_replica_unavailable"
	case stats.CapacityReportV2 && stats.AvailableSlots <= 0:
		return false, "advertised_slots_exhausted"
	case maxInt(stats.HeartbeatInFlight, stats.ActiveAssignments) >= effectiveCapacity(stats, s.Config):
		return false, "capacity_exhausted"
	}
	return true, ""
}
