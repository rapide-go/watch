package watch

import (
	_ "embed"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rapide-go/rapide/container"
	"github.com/rapide-go/rapide/foundation"
	"github.com/rapide-go/rapide/http/ctx"
	router "github.com/rapide-go/rapide/routing"
	"github.com/rapide-go/rapide/support/option"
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

// Configure applies generic Option[Config] functional options to Rapide Watch.
func Configure(opts ...Option) {
	cfgMu.Lock()
	option.Apply(&globalCfg, opts...)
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

// Record logs a custom observability event ("query", "job", "event", etc.) into Rapide Watch.
func Record(kind, title string, durationMS int64, meta map[string]any) {
	if !getConfig().Enabled {
		return
	}
	DefaultStore.Record(kind, title, 0, durationMS, meta)
}

// RecordQuery logs a SQL query execution into Rapide Watch.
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

// Middleware records every HTTP request (skipping Watch itself and ignored paths) into DefaultStore.
func Middleware(prefix ...string) router.Middleware {
	overridePrefix := ""
	if len(prefix) > 0 && prefix[0] != "" {
		overridePrefix = "/" + strings.Trim(prefix[0], "/")
	}
	return func(next router.Handler) router.Handler {
		return func(c *ctx.Ctx) error {
			cfg := getConfig()
			if !cfg.Enabled {
				return next(c)
			}
			p := cfg.Prefix
			if overridePrefix != "" {
				p = overridePrefix
			}
			reqPath := c.Request.URL.Path
			if strings.HasPrefix(reqPath, p) || isIgnoredPath(reqPath, cfg.IgnorePaths) {
				return next(c)
			}

			start := time.Now()
			err := next(c)
			if err != nil && !c.Written() {
				c.WriteError(err)
				err = nil
			}
			DefaultStore.Record(
				"request",
				c.Request.Method+" "+reqPath,
				c.StatusCode(),
				time.Since(start).Milliseconds(),
				map[string]any{"bytes": c.BytesWritten()},
			)
			return err
		}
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

func guardMiddleware(cfgFn func() Config) router.Middleware {
	return func(next router.Handler) router.Handler {
		return func(c *ctx.Ctx) error {
			applySecurityHeaders(c.Writer)
			if !cfgFn().isAuthorized(c) {
				return &ctx.HTTPError{Code: http.StatusForbidden, Message: "watch access denied"}
			}
			return next(c)
		}
	}
}

// Mount attaches the hardened Rapide Watch dashboard, JSON snapshot API, and SSE stream.
func Mount(r *router.Router, opts ...Option) {
	if len(opts) > 0 {
		Configure(opts...)
	}
	cfg := getConfig()
	p := cfg.Prefix
	if p == "" {
		p = "/_watch"
	}

	guard := guardMiddleware(getConfig)

	r.Get(p, func(c *ctx.Ctx) error {
		return c.HTML(dashboardHTML)
	}, guard).As("watch.dashboard")

	r.Get(p+"/api/snapshot", func(c *ctx.Ctx) error {
		return c.JSON(Capture(DefaultStore))
	}, guard).As("watch.snapshot")

	r.Post(p+"/api/clear", func(c *ctx.Ctx) error {
		DefaultStore.Clear()
		invalidateSnapshotCache()
		return c.Status(http.StatusNoContent).NoContent()
	}, guard).As("watch.clear")

	r.Get(p+"/stream", func(c *ctx.Ctx) error {
		curCfg := getConfig()
		if int(activeStreams.Add(1)) > curCfg.MaxStreamClients {
			activeStreams.Add(-1)
			return &ctx.HTTPError{Code: http.StatusServiceUnavailable, Message: "watch stream limit reached"}
		}
		defer activeStreams.Add(-1)

		sse := c.SSE()
		_ = sse.SendJSON("snapshot", Capture(DefaultStore))

		interval := curCfg.StreamInterval
		if interval < 250*time.Millisecond {
			interval = time.Second
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-sse.Done():
				return nil
			case <-ticker.C:
				if err := sse.SendJSON("snapshot", Capture(DefaultStore)); err != nil {
					return nil
				}
			}
		}
	}, guard).As("watch.stream")
}

// Provider hooks Rapide Watch into the application lifecycle:
//   - Registers unhandled exception reporting via ctx.Report(...)
//   - Auto-mounts the hardened `/_watch` dashboard on app.OnBooted(...)
type Provider struct {
	foundation.BaseProvider
	Options []Option
}

func (p Provider) Register(app *foundation.App) error {
	if len(p.Options) > 0 {
		Configure(p.Options...)
	}
	container.Bind[*RingStore](app.Container, DefaultStore)
	ctx.Report(func(c *ctx.Ctx, err error) {
		if !getConfig().Enabled {
			return
		}
		path := ""
		if c != nil && c.Request != nil && c.Request.URL != nil {
			path = c.Request.URL.Path
		}
		DefaultStore.Record("exception", err.Error(), 500, 0, map[string]any{
			"path": path,
		})
	})
	return nil
}

func (p Provider) Boot(app *foundation.App) error {
	app.OnBooted(func(a *foundation.App) error {
		if r, err := container.TryResolve[*router.Router](a.Container); err == nil && r != nil {
			Mount(r)
		}
		return nil
	})
	return nil
}

func init() {
	foundation.AddProvider(Provider{})
}
