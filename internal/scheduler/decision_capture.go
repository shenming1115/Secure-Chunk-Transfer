package scheduler

import "sort"

// finalizeDecisionCandidates uses the final pools consumed by bestCandidate.
// Rank is the actual selection order, including the exploration tie breakers;
// it is not an after-the-fact ranking based on a later checkpoint.
func (s *State) finalizeDecisionCandidates(healthy, fallback []*agentCandidate) {
	trace := &s.LastDecisionTrace
	roundRobin := s.Config.SelectionStrategy == "round-robin"
	exploring := !roundRobin && s.Config.EnableExploration && s.Config.ExplorationEvery > 0 && s.SelectionCount%s.Config.ExplorationEvery == 0
	trace.SelectionCriterion = "score"
	if exploring {
		trace.SelectionCriterion = "least_assigned_exploration"
	}
	if roundRobin {
		trace.SelectionCriterion = "round-robin"
	}
	byID := make(map[string]*CandidateDecision, len(trace.Candidates))
	for i := range trace.Candidates {
		c := &trace.Candidates[i]
		byID[c.AgentID] = c
		if c.Eligible {
			c.Eligible = false
			c.SelectionPool = ""
			c.Exclusion = "diversity_constraint"
		}
	}
	rank := 0
	for _, pool := range []struct {
		name       string
		candidates []*agentCandidate
	}{{"healthy", healthy}, {"fallback", fallback}} {
		ordered := append([]*agentCandidate(nil), pool.candidates...)
		sort.Slice(ordered, func(i, j int) bool {
			a, b := ordered[i], ordered[j]
			if roundRobin {
				return s.roundRobinLess(a.ID, b.ID)
			}
			if exploring && a.Stats.Assigned != b.Stats.Assigned {
				return a.Stats.Assigned < b.Stats.Assigned
			}
			if !exploring {
				x, y := byID[a.ID].FinalScore, byID[b.ID].FinalScore
				if x != y {
					return x > y
				}
			}
			return a.ID < b.ID
		})
		for _, candidate := range ordered {
			rank++
			c := byID[candidate.ID]
			c.Eligible, c.Exclusion, c.SelectionPool, c.Rank = true, "", pool.name, rank
			c.ExplorationCandidate = exploring
		}
	}
}

func (s *State) roundRobinLess(a, b string) bool {
	afterA, afterB := a > s.RoundRobinAfter, b > s.RoundRobinAfter
	if afterA != afterB {
		return afterA
	}
	return a < b
}
