package cluster

import (
	"slices"
	"strings"
	"time"
)

const (
	defaultMaxQueueSize     = 256
	defaultMaxTeamSlotShare = 0.75
	agingWeightPerSecond    = 5.0
)

// MatchesHardSelector checks whether worker satisfies 100% of RequiredLabels and RequiredTools,
// independent of current slot occupancy.
func MatchesHardSelector(w WorkerSpec, sel LabelSelector) bool {
	for k, want := range sel.RequiredLabels {
		got, ok := w.Labels[k]
		if !ok || got != want {
			return false
		}
	}
	for _, reqTool := range sel.RequiredTools {
		if reqTool == "" {
			continue
		}
		if !slices.Contains(w.Tools, reqTool) {
			return false
		}
	}
	return true
}

// ScoreWorker evaluates hard constraints, health/capacity eligibility, and soft affinity scoring.
// Eligible workers must be online, have free slots (ActiveSlots < SlotsCapacity), and match
// 100% of hard selector requirements.
func ScoreWorker(w WorkerSpec, sel LabelSelector) (eligible bool, score float64) {
	if w.Status != WorkerStatusOnline {
		return false, 0
	}
	if w.SlotsCapacity <= 0 || w.ActiveSlots >= w.SlotsCapacity {
		return false, 0
	}
	if !MatchesHardSelector(w, sel) {
		return false, 0
	}

	// Base soft affinity score from preferred_labels weights.
	for k, weight := range sel.PreferredLabels {
		// Support both "key=val" and exact key presence / "true" value forms.
		if eqIdx := strings.IndexByte(k, '='); eqIdx > 0 {
			lk := k[:eqIdx]
			lv := k[eqIdx+1:]
			if w.Labels[lk] == lv {
				score += float64(weight)
			}
		} else if val, ok := w.Labels[k]; ok && val != "" && val != "false" {
			score += float64(weight)
		}
	}

	// Free slot ratio bonus (0..25) to spread load smoothly across matching workers.
	freeRatio := float64(w.SlotsCapacity-w.ActiveSlots) / float64(w.SlotsCapacity)
	score += freeRatio * 25.0

	// Heartbeat RTT bonus (0..10): lower latency wins ties.
	rtt := w.Telemetry.HeartbeatRTTMS
	if rtt < 0 {
		rtt = 0
	}
	score += 10.0 / (1.0 + rtt/20.0)

	return true, score
}

// SelectBestWorker chooses the highest-scoring eligible online worker for sel.
// Returns:
//   - (worker, true, nil) when an eligible worker with available capacity is found
//   - (zero, false, ErrNoMatchingWorker) when NO non-revoked/non-offline worker matches hard labels
//   - (zero, false, ErrCapacityExceeded) when matching online workers exist but all slots are occupied
func SelectBestWorker(workers []WorkerSpec, sel LabelSelector) (WorkerSpec, bool, error) {
	hasMatchingCandidate := false
	var (
		best      WorkerSpec
		bestScore float64
		found     bool
	)

	// Sort deterministically by ID so equal scores have stable tie-breaking.
	sorted := make([]WorkerSpec, len(workers))
	copy(sorted, workers)
	slices.SortFunc(sorted, func(a, b WorkerSpec) int {
		return strings.Compare(a.ID, b.ID)
	})

	for _, w := range sorted {
		if w.Status == WorkerStatusOnline && MatchesHardSelector(w, sel) {
			hasMatchingCandidate = true
		}
		ok, sc := ScoreWorker(w, sel)
		if !ok {
			continue
		}
		if !found || sc > bestScore {
			best = w
			bestScore = sc
			found = true
		}
	}
	if found {
		return best, true, nil
	}
	if !hasMatchingCandidate {
		return WorkerSpec{}, false, ErrNoMatchingWorker
	}
	return WorkerSpec{}, false, ErrCapacityExceeded
}

type queuedDispatch struct {
	id         string
	req        RemoteSubagentRequest
	priority   Priority
	teamID     string
	enqueuedAt time.Time
	deadline   time.Time
	notifyCh   chan queuedResult
	cancelled  bool
}

type queuedResult struct {
	assign *Assignment
	err    error
}

// effectiveScore combines base priority tier with anti-starvation aging.
func (q *queuedDispatch) effectiveScore(now time.Time) float64 {
	ageSec := now.Sub(q.enqueuedAt).Seconds()
	if ageSec < 0 {
		ageSec = 0
	}
	return priorityBaseWeight(q.priority) + ageSec*agingWeightPerSecond
}

// filterWorkers applies WorkerFilter criteria deterministically.
func filterWorkers(workers []WorkerSpec, f WorkerFilter) []WorkerSpec {
	out := make([]WorkerSpec, 0, len(workers))
	for _, w := range workers {
		if f.Status != "" && w.Status != f.Status {
			continue
		}
		if f.Tool != "" && !slices.Contains(w.Tools, f.Tool) {
			continue
		}
		matched := true
		for k, v := range f.Labels {
			if w.Labels[k] != v {
				matched = false
				break
			}
		}
		if !matched {
			continue
		}
		out = append(out, w.Clone())
	}
	slices.SortFunc(out, func(a, b WorkerSpec) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out
}
