package watch

import (
	"context"
	_ "embed"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rapide-go/rapide"
	"github.com/rapide-go/rapide/database"
)

//go:embed dashboard.html
var dashboardHTML []byte

var (
	cfgMu     sync.RWMutex
	globalCfg = DefaultConfig()

	activeStreams atomic.Int32
)

// DefaultStore is the shared bounded O(1) ring buffer powering Rapide Watch.
var DefaultStore = NewRingStore(500)

// Configure applies functional options to Rapide Watch.
func Configure(opts ...Option) {
	cfgMu.Lock()
	for _, opt := range opts {
		if opt != nil {
			opt(&globalCfg)
		}
	}
	cfg := globalCfg
	cfgMu.Unlock()

	if cfg.MaxEntries != DefaultStore.maxSize || cfg.MaxTrackedRoutes != DefaultStore.maxTrackedRoutes {
		DefaultStore = NewRingStore(cfg.MaxEntries, cfg.MaxTrackedRoutes)
	}
	invalidateSnapshotCache()
}

func getConfig() Config {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return globalCfg
}

// Record logs a custom observability event ("query", "job", "event", etc.) into DefaultStore.
func Record(kind, title string, durationMS int64, meta map[string]any) {
	if !getConfig().Enabled {
		return
	}
	DefaultStore.Record(kind, title, 0, durationMS, meta)
}

// RecordQuery logs a SQL query execution into DefaultStore.
func RecordQuery(sql string, durationMS int64, meta map[string]any) {
	Record("query", sql, durationMS, meta)
}

// RecordJob logs a background job execution (err == nil -> OK, non-nil -> failed).
func RecordJob(name string, durationMS int64, err error) {
	if !getConfig().Enabled {
		return
	}
	status := 0
	var meta map[string]any
	if err != nil {
		status = 1
		meta = map[string]any{"error": err.Error()}
	}
	DefaultStore.Record("job", name, status, durationMS, meta)
}

// QueryHook returns a database.QueryHook that records every SQL query into store (defaults to DefaultStore).
func QueryHook(store ...*RingStore) database.QueryHook {
	st := DefaultStore
	if len(store) > 0 && store[0] != nil {
		st = store[0]
	}
	return func(_ context.Context, query string, dur time.Duration, err error) {
		if !getConfig().Enabled {
			return
		}
		status := 0
		var meta map[string]any
		if err != nil {
			status = 1
			meta = map[string]any{"error": err.Error()}
		}
		st.Record("query", query, status, dur.Milliseconds(), meta)
	}
}

// LogHandler returns a slog.Handler that forwards Error-level log records into store as exceptions,
// designed to plug directly into slog.NewMultiHandler / log.New(..., watch.LogHandler()).
func LogHandler(store ...*RingStore) slog.Handler {
	st := DefaultStore
	if len(store) > 0 && store[0] != nil {
		st = store[0]
	}
	return &watchLogHandler{store: st}
}

type watchLogHandler struct {
	store *RingStore
}

func (h *watchLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelError && getConfig().Enabled
}

func (h *watchLogHandler) Handle(_ context.Context, r slog.Record) error {
	meta := make(map[string]any)
	r.Attrs(func(a slog.Attr) bool {
		meta[a.Key] = a.Value.Any()
		return true
	})
	h.store.Record("exception", r.Message, 500, 0, meta)
	return nil
}

func (h *watchLogHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *watchLogHandler) WithGroup(_ string) slog.Handler      { return h }

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bytes += n
	return n, err
}

func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Middleware records every HTTP request (skipping Watch itself and ignored paths) into DefaultStore.
func Middleware(prefix ...string) func(http.Handler) http.Handler {
	overridePrefix := ""
	if len(prefix) > 0 && prefix[0] != "" {
		overridePrefix = "/" + strings.Trim(prefix[0], "/")
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cfg := getConfig()
			if !cfg.Enabled {
				next.ServeHTTP(w, r)
				return
			}
			p := cfg.Prefix
			if overridePrefix != "" {
				p = overridePrefix
			}
			reqPath := r.URL.Path
			if strings.HasPrefix(reqPath, p) || isIgnoredPath(reqPath, cfg.IgnorePaths) {
				next.ServeHTTP(w, r)
				return
			}

			start := time.Now()
			rec := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)

			DefaultStore.Record(
				"request",
				r.Method+" "+reqPath,
				rec.status,
				time.Since(start).Milliseconds(),
				map[string]any{"bytes": rec.bytes},
			)
		})
	}
}

func isIgnoredPath(path string, ignored []string) bool {
	for _, p := range ignored {
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func applySecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
}

func guardMiddleware(cfgFn func() Config) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			applySecurityHeaders(w)
			if !cfgFn().isAuthorized(r) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"status":403,"error":"watch access denied"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// Mount attaches the hardened Rapide Watch dashboard, JSON snapshot API, and SSE stream on r.
func Mount(r *rapide.Router, opts ...Option) {
	if len(opts) > 0 {
		Configure(opts...)
	}
	cfg := getConfig()
	p := cfg.Prefix
	if p == "" {
		p = "/_watch"
	}

	guard := guardMiddleware(getConfig)

	r.Get(p, func(w http.ResponseWriter, _ *http.Request) error {
		return rapide.HTML(w, http.StatusOK, string(dashboardHTML))
	}, guard).Name("watch.dashboard")

	r.Get(p+"/api/snapshot", func(w http.ResponseWriter, _ *http.Request) error {
		return rapide.JSON(w, http.StatusOK, Capture(DefaultStore))
	}, guard).Name("watch.snapshot")

	r.Post(p+"/api/clear", func(w http.ResponseWriter, _ *http.Request) error {
		DefaultStore.Clear()
		invalidateSnapshotCache()
		return rapide.NoContent(w)
	}, guard).Name("watch.clear")

	r.Get(p+"/stream", func(w http.ResponseWriter, req *http.Request) error {
		curCfg := getConfig()
		if int(activeStreams.Add(1)) > curCfg.MaxStreamClients {
			activeStreams.Add(-1)
			return rapide.Abort(http.StatusServiceUnavailable, "watch stream limit reached")
		}
		defer activeStreams.Add(-1)

		flusher, ok := w.(http.Flusher)
		if !ok {
			return rapide.Abort(http.StatusInternalServerError, "streaming unsupported")
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		sendSnap := func() error {
			raw, err := json.Marshal(Capture(DefaultStore))
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", raw); err != nil {
				return err
			}
			flusher.Flush()
			return nil
		}

		if err := sendSnap(); err != nil {
			return nil
		}

		interval := curCfg.StreamInterval
		if interval < 250*time.Millisecond {
			interval = time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-req.Context().Done():
				return nil
			case <-ticker.C:
				if err := sendSnap(); err != nil {
					return nil
				}
			}
		}
	}, guard).Name("watch.stream")
}
