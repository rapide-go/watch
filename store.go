package watch

import (
	"slices"
	"sync"
	"time"
)

// Entry represents a recorded observability event (request, exception, query, job, event).
type Entry struct {
	ID         int64          `json:"id"`
	Kind       string         `json:"kind"` // "request", "exception", "job", "query", "event"
	Title      string         `json:"title"`
	Status     int            `json:"status,omitempty"`
	DurationMS int64          `json:"duration_ms,omitempty"`
	Meta       map[string]any `json:"meta,omitempty"`
	Timestamp  time.Time      `json:"timestamp"`
}

// RingStore is a thread-safe, O(1) memory-bounded circular buffer for live observability entries.
type RingStore struct {
	mu               sync.RWMutex
	maxSize          int
	maxTrackedRoutes int
	nextID           int64
	entries          []Entry
	head             int // next write index in circular buffer
	count            int // number of valid entries (<= maxSize)
	slowest          map[string]int64
	reqTotal         int64
	errTotal         int64
	jobOK            int64
	jobFail          int64
	queryTotal       int64
}

// NewRingStore creates a bounded O(1) circular observability store (default 500 entries).
func NewRingStore(maxSize int, maxTrackedRoutes ...int) *RingStore {
	if maxSize < 50 {
		maxSize = 500
	}
	maxRoutes := 256
	if len(maxTrackedRoutes) > 0 && maxTrackedRoutes[0] > 0 {
		maxRoutes = maxTrackedRoutes[0]
	}
	return &RingStore{
		maxSize:          maxSize,
		maxTrackedRoutes: maxRoutes,
		entries:          make([]Entry, maxSize),
		slowest:          make(map[string]int64, min(maxRoutes, 64)),
	}
}

// Record appends an entry in O(1) time, redacts sensitive metadata, and updates bounded counters.
func (s *RingStore) Record(kind, title string, status int, durationMS int64, meta map[string]any) Entry {
	cleanTitle := SanitizeTitle(title)
	cleanMeta := RedactMeta(meta)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextID++
	e := Entry{
		ID:         s.nextID,
		Kind:       kind,
		Title:      cleanTitle,
		Status:     status,
		DurationMS: durationMS,
		Meta:       cleanMeta,
		Timestamp:  time.Now().UTC(),
	}

	s.entries[s.head] = e
	s.head = (s.head + 1) % s.maxSize
	if s.count < s.maxSize {
		s.count++
	}

	switch kind {
	case "request":
		s.reqTotal++
		if status >= 500 {
			s.errTotal++
		}
		// Skip 404/405 paths from slow-route map so random-URL scans cannot pollute or grow it.
		if status != 404 && status != 405 {
			s.trackSlowRouteLocked(cleanTitle, durationMS)
		}
	case "exception":
		s.errTotal++
	case "job":
		if status == 0 {
			s.jobOK++
		} else {
			s.jobFail++
		}
	case "query":
		s.queryTotal++
	}
	return e
}

// trackSlowRouteLocked records peak latency while strictly bounding map cardinality.
func (s *RingStore) trackSlowRouteLocked(route string, durationMS int64) {
	if prev, exists := s.slowest[route]; exists {
		if durationMS > prev {
			s.slowest[route] = durationMS
		}
		return
	}
	if len(s.slowest) < s.maxTrackedRoutes {
		s.slowest[route] = durationMS
		return
	}
	// Evict the fastest route if the new route is slower.
	var minKey string
	var minVal int64 = -1
	for k, v := range s.slowest {
		if minVal == -1 || v < minVal {
			minVal = v
			minKey = k
		}
	}
	if minKey != "" && durationMS > minVal {
		delete(s.slowest, minKey)
		s.slowest[route] = durationMS
	}
}

// Recent returns the latest n entries newest-first (optionally filtered by kind).
func (s *RingStore) Recent(kind string, limit int) []Entry {
	if limit <= 0 {
		limit = 50
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]Entry, 0, min(limit, s.count))
	for i := 0; i < s.count && len(out) < limit; i++ {
		idx := (s.head - 1 - i + s.maxSize) % s.maxSize
		e := s.entries[idx]
		if kind == "" || e.Kind == kind {
			e.Meta = cloneMeta(e.Meta)
			out = append(out, e)
		}
	}
	return out
}

// P95LatencyMS returns the 95th-percentile latency across buffered request entries.
func (s *RingStore) P95LatencyMS() int64 {
	s.mu.RLock()
	latencies := make([]int64, 0, s.count)
	for i := 0; i < s.count; i++ {
		idx := (s.head - 1 - i + s.maxSize) % s.maxSize
		if s.entries[idx].Kind == "request" {
			latencies = append(latencies, s.entries[idx].DurationMS)
		}
	}
	s.mu.RUnlock()

	if len(latencies) == 0 {
		return 0
	}
	slices.Sort(latencies)
	p95Idx := int(float64(len(latencies)-1) * 0.95)
	return latencies[p95Idx]
}

// Clear resets the ring buffer and tracked slow routes.
func (s *RingStore) Clear() {
	s.mu.Lock()
	clear(s.entries)
	s.head = 0
	s.count = 0
	s.slowest = make(map[string]int64)
	s.mu.Unlock()
}

// SlowRoute reports a route's peak latency.
type SlowRoute struct {
	Route      string `json:"route"`
	MaxDelayMS int64  `json:"max_ms"`
}

func (s *RingStore) topSlowest(limit int) []SlowRoute {
	s.mu.RLock()
	out := make([]SlowRoute, 0, len(s.slowest))
	for r, ms := range s.slowest {
		out = append(out, SlowRoute{Route: r, MaxDelayMS: ms})
	}
	s.mu.RUnlock()

	slices.SortFunc(out, func(a, b SlowRoute) int {
		if b.MaxDelayMS > a.MaxDelayMS {
			return 1
		}
		if b.MaxDelayMS < a.MaxDelayMS {
			return -1
		}
		return 0
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
