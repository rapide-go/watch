package watch

import (
	"runtime"
	"sync"
	"time"

	schedule "github.com/rapide-go/rapide/console/scheduling"
	"github.com/rapide-go/rapide/container"
	"github.com/rapide-go/rapide/queue"
)

var (
	startedAt = time.Now()

	snapCacheMu   sync.Mutex
	snapCached    Snapshot
	snapCachedAt  time.Time
	snapCachedFor *RingStore
)

// RuntimeStats captures live Go runtime & GC telemetry.
type RuntimeStats struct {
	UptimeSeconds int64   `json:"uptime_seconds"`
	Goroutines    int     `json:"goroutines"`
	CPUs          int     `json:"cpus"`
	HeapAllocMB   float64 `json:"heap_alloc_mb"`
	SysMB         float64 `json:"sys_mb"`
	NumGC         uint32  `json:"num_gc"`
	LastGCPauseMS float64 `json:"last_gc_pause_ms"`
	GoVersion     string  `json:"go_version"`
}

// Snapshot is the complete real-time state rendered by the Watch dashboard & SSE stream.
type Snapshot struct {
	Runtime    RuntimeStats        `json:"runtime"`
	Requests   int64               `json:"requests_total"`
	Errors     int64               `json:"errors_total"`
	QueriesTot int64               `json:"queries_total"`
	JobsOK     int64               `json:"jobs_ok"`
	JobsFailed int64               `json:"jobs_failed"`
	P95MS      int64               `json:"p95_ms"`
	Queues     []string            `json:"queues"`
	Tasks      []schedule.TaskInfo `json:"tasks"`
	Slowest    []SlowRoute         `json:"slowest_routes"`
	Recent     []Entry             `json:"recent"`
	Queries    []Entry             `json:"queries"`
	Jobs       []Entry             `json:"jobs"`
	Exceptions []Entry             `json:"exceptions"`
}

// Capture builds a live Snapshot with short-TTL caching (default 500ms) so concurrent SSE
// subscribers never trigger a storm of runtime.ReadMemStats stop-the-world pauses.
func Capture(store *RingStore) Snapshot {
	ttl := getConfig().SnapshotCacheTTL
	if ttl > 0 {
		snapCacheMu.Lock()
		if snapCachedFor == store && time.Since(snapCachedAt) < ttl {
			cached := snapCached
			snapCacheMu.Unlock()
			return cached
		}
		snapCacheMu.Unlock()
	}

	snap := captureFresh(store)

	if ttl > 0 {
		snapCacheMu.Lock()
		snapCached = snap
		snapCachedAt = time.Now()
		snapCachedFor = store
		snapCacheMu.Unlock()
	}
	return snap
}

func invalidateSnapshotCache() {
	snapCacheMu.Lock()
	snapCachedAt = time.Time{}
	snapCacheMu.Unlock()
}

func captureFresh(store *RingStore) Snapshot {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	var lastPauseMS float64
	if ms.NumGC > 0 {
		lastPauseMS = float64(ms.PauseNs[(ms.NumGC+255)%256]) / 1e6
	}

	var queues []string
	if qm, err := container.TryUse[*queue.Pool](); err == nil && qm != nil {
		queues = []string{"default"}
	}
	if mgr := tryQueueNames(); len(mgr) > 0 {
		queues = mgr
	}

	var tasks []schedule.TaskInfo
	if sched, err := container.TryUse[*schedule.Scheduler](); err == nil && sched != nil {
		tasks = sched.Tasks()
	}

	store.mu.RLock()
	reqTotal := store.reqTotal
	errTotal := store.errTotal
	queryTotal := store.queryTotal
	jobOK := store.jobOK
	jobFail := store.jobFail
	store.mu.RUnlock()

	return Snapshot{
		Runtime: RuntimeStats{
			UptimeSeconds: int64(time.Since(startedAt).Seconds()),
			Goroutines:    runtime.NumGoroutine(),
			CPUs:          runtime.NumCPU(),
			HeapAllocMB:   float64(ms.HeapAlloc) / (1024 * 1024),
			SysMB:         float64(ms.Sys) / (1024 * 1024),
			NumGC:         ms.NumGC,
			LastGCPauseMS: lastPauseMS,
			GoVersion:     runtime.Version(),
		},
		Requests:   reqTotal,
		Errors:     errTotal,
		QueriesTot: queryTotal,
		JobsOK:     jobOK,
		JobsFailed: jobFail,
		P95MS:      store.P95LatencyMS(),
		Queues:     queues,
		Tasks:      tasks,
		Slowest:    store.topSlowest(8),
		Recent:     store.Recent("request", 40),
		Queries:    store.Recent("query", 30),
		Jobs:       store.Recent("job", 30),
		Exceptions: store.Recent("exception", 25),
	}
}

func tryQueueNames() []string {
	defer func() { _ = recover() }()
	return queue.Manager().Names()
}
