# Rapide Watch

Real-time observability dashboard (`/_watch`) for **Rapide** applications — capturing HTTP requests, slow routes, SQL queries, error logs, and live Go runtime metrics in a zero-dependency package.

## Installation

```bash
go get github.com/rapide-go/watch@latest
```

## Usage

```go
import (
	"github.com/rapide-go/rapide/database"
	applog "github.com/rapide-go/rapide/log"
	watch "github.com/rapide-go/watch"
)

// 1. Capture error logs via Go 1.26 slog.NewMultiHandler
logger, closer, err := applog.New(cfg.Log, watch.LogHandler())

// 2. Capture SQL queries (including sqlc queries)
db, err := database.Open(ctx, cfg.DB, database.WithQueryHook(watch.QueryHook()))

// 3. Record HTTP requests & mount /_watch dashboard
r.Use(watch.Middleware())
watch.Mount(r, watch.WithScheduler(sched), watch.WithQueues("default"))
```

Visit `http://localhost:8080/_watch` (localhost-only by default; configure `WATCH_TOKEN` or `watch.WithAuthorize(...)` for remote access).
