package watch_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/rapide-go/rapide/http/ctx"
	router "github.com/rapide-go/rapide/routing"
	watch "github.com/rapide-go/watch"
)

func TestRingStoreCircularAndBoundedSlowRoutes(t *testing.T) {
	store := watch.NewRingStore(50, 10)

	// Overflow circular buffer (120 writes into cap 50)
	for i := 1; i <= 120; i++ {
		store.Record("request", fmt.Sprintf("GET /item/%d", i), 200, int64(i), nil)
	}

	recent := store.Recent("request", 100)
	if len(recent) != 50 {
		t.Fatalf("expected 50 buffered entries, got %d", len(recent))
	}
	if recent[0].Title != "GET /item/120" {
		t.Fatalf("expected newest entry GET /item/120, got %q", recent[0].Title)
	}

	// Verify 404 scans do not pollute slowest routes and cap is respected
	for i := range 100 {
		store.Record("request", fmt.Sprintf("GET /missing/%d", i), 404, 9999, nil)
	}
	snap := watch.Capture(store)
	if len(snap.Slowest) > 8 {
		t.Fatalf("expected at most 8 slowest routes, got %d", len(snap.Slowest))
	}
	for _, s := range snap.Slowest {
		if s.MaxDelayMS == 9999 {
			t.Fatalf("404 route polluted slowest routes: %+v", s)
		}
	}
}

func TestSensitiveRedactionAndSanitization(t *testing.T) {
	store := watch.NewRingStore(50)
	e := store.Record("request", "GET /reset?token=supersecret123", 200, 12, map[string]any{
		"password": "hunter2",
		"api_key":  "sk_live_123",
		"nested": map[string]any{
			"authorization": "Bearer xyz",
			"safe":          "ok",
		},
		"bytes": 42,
	})

	if e.Title != "GET /reset" {
		t.Fatalf("expected query string stripped, got %q", e.Title)
	}
	if e.Meta["password"] != "[REDACTED]" || e.Meta["api_key"] != "[REDACTED]" {
		t.Fatalf("expected top-level secrets redacted, got %+v", e.Meta)
	}
	nested := e.Meta["nested"].(map[string]any)
	if nested["authorization"] != "[REDACTED]" || nested["safe"] != "ok" {
		t.Fatalf("expected nested secret redacted, got %+v", nested)
	}
}

func TestAuthorizationGuardAndSecurityHeaders(t *testing.T) {
	watch.Configure(
		watch.WithPrefix("/_watch"),
		watch.WithToken("secret-watch-token"),
		watch.WithAllowRemote(false),
	)
	defer watch.Configure(watch.WithToken(""), watch.WithAuthorize(nil))

	r := router.New()
	watch.Mount(r)

	// 1. Remote request without token -> 403 Forbidden
	req := httptest.NewRequest(http.MethodGet, "/_watch/api/snapshot", nil)
	req.RemoteAddr = "203.0.113.10:55555"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated remote request, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %+v", rec.Header())
	}

	// 2. Remote request with valid Bearer token -> 200 OK
	req2 := httptest.NewRequest(http.MethodGet, "/_watch/api/snapshot", nil)
	req2.RemoteAddr = "203.0.113.10:55555"
	req2.Header.Set("Authorization", "Bearer secret-watch-token")
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", rec2.Code)
	}

	// 3. Localhost request without token -> 200 OK
	req3 := httptest.NewRequest(http.MethodGet, "/_watch/api/snapshot", nil)
	req3.RemoteAddr = "127.0.0.1:12345"
	rec3 := httptest.NewRecorder()
	r.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 for localhost, got %d", rec3.Code)
	}
}

func TestConcurrentSafety(t *testing.T) {
	store := watch.NewRingStore(100)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				store.Record("request", fmt.Sprintf("GET /w/%d/%d", id, i), 200, int64(i), map[string]any{"token": "x"})
				_ = watch.Capture(store)
			}
		}(g)
	}
	wg.Wait()
}

func TestCustomAuthorizeOption(t *testing.T) {
	watch.Configure(watch.WithAuthorize(func(c *ctx.Ctx) bool {
		return c.Header("X-Admin") == "yes"
	}))
	defer watch.Configure(watch.WithAuthorize(nil))

	r := router.New()
	watch.Mount(r)

	req := httptest.NewRequest(http.MethodGet, "/_watch/api/snapshot", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}

	req.Header.Set("X-Admin", "yes")
	rec2 := httptest.NewRecorder()
	r.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
}
