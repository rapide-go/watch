# Rapide Watch

Real-time observability dashboard (`/_watch`) for **Rapide** applications — capturing HTTP requests, slow routes, SQL queries, exceptions, and live SSE metrics in a single zero-dependency Go package.

## Installation

```bash
go get github.com/rapide-go/watch
```

## Usage

```go
import watch "github.com/rapide-go/watch"

app, err := rapide.New(
    rapide.WithMiddleware(middleware.WebDefaults(
        watch.Middleware(),
    )...),
)
```

Visit `http://localhost:8080/_watch` (localhost-only by default; configure `WATCH_TOKEN` or `watch.WithAuthorize(...)` for remote access).
