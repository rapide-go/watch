package watch

import (
	"crypto/subtle"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	schedule "github.com/rapide-go/rapide/console/scheduling"
)

// Option configures Watch Config.
type Option func(*Config)

// Config controls security, retention, and streaming limits for Rapide Watch.
type Config struct {
	Prefix           string
	Enabled          bool
	MaxEntries       int
	MaxTrackedRoutes int
	MaxStreamClients int
	StreamInterval   time.Duration
	SnapshotCacheTTL time.Duration
	AllowRemote      bool
	Token            string
	Authorize        func(r *http.Request) bool
	IgnorePaths      []string
	Scheduler        *schedule.Scheduler
	Queues           []string
}

// DefaultConfig returns hardened production-safe defaults.
func DefaultConfig() Config {
	return Config{
		Prefix:           "/_watch",
		Enabled:          true,
		MaxEntries:       500,
		MaxTrackedRoutes: 256,
		MaxStreamClients: 16,
		StreamInterval:   1 * time.Second,
		SnapshotCacheTTL: 500 * time.Millisecond,
		Token:            os.Getenv("WATCH_TOKEN"),
		IgnorePaths:      []string{"/up", "/build/", "/favicon.ico"},
	}
}

func WithPrefix(prefix string) Option {
	return func(c *Config) {
		if prefix != "" {
			c.Prefix = "/" + strings.Trim(prefix, "/")
		}
	}
}

func WithEnabled(enabled bool) Option {
	return func(c *Config) { c.Enabled = enabled }
}

func WithMaxEntries(n int) Option {
	return func(c *Config) {
		if n >= 50 {
			c.MaxEntries = n
		}
	}
}

func WithMaxStreamClients(n int) Option {
	return func(c *Config) {
		if n >= 1 {
			c.MaxStreamClients = n
		}
	}
}

func WithStreamInterval(d time.Duration) Option {
	return func(c *Config) {
		if d >= 250*time.Millisecond {
			c.StreamInterval = d
		}
	}
}

// WithAuthorize sets a custom authorization predicate for accessing Watch endpoints.
func WithAuthorize(fn func(r *http.Request) bool) Option {
	return func(c *Config) { c.Authorize = fn }
}

// WithToken requires a constant-time bearer/header/query token for remote access.
func WithToken(token string) Option {
	return func(c *Config) { c.Token = token }
}

// WithAllowRemote allows non-localhost access without a token (use only behind VPN/proxy auth).
func WithAllowRemote(allow bool) Option {
	return func(c *Config) { c.AllowRemote = allow }
}

// WithIgnorePaths appends URL path prefixes to exclude from request recording.
func WithIgnorePaths(prefixes ...string) Option {
	return func(c *Config) {
		c.IgnorePaths = append(c.IgnorePaths, prefixes...)
	}
}

// WithScheduler attaches a Scheduler so Watch displays scheduled tasks.
func WithScheduler(s *schedule.Scheduler) Option {
	return func(c *Config) { c.Scheduler = s }
}

// WithQueues attaches queue names displayed in Watch.
func WithQueues(names ...string) Option {
	return func(c *Config) { c.Queues = names }
}

func (cfg Config) isAuthorized(r *http.Request) bool {
	if !cfg.Enabled {
		return false
	}
	if cfg.Authorize != nil {
		return cfg.Authorize(r)
	}
	if cfg.Token != "" {
		if matchWatchToken(r, cfg.Token) {
			return true
		}
		return isLoopbackRequest(r)
	}
	if cfg.AllowRemote {
		return true
	}
	return isLoopbackRequest(r)
}

func matchWatchToken(r *http.Request, expected string) bool {
	if expected == "" {
		return false
	}
	candidate := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if candidate == "" {
		candidate = r.Header.Get("X-Watch-Token")
	}
	if candidate == "" {
		candidate = r.URL.Query().Get("token")
	}
	if len(candidate) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
