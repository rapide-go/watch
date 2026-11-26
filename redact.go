package watch

import (
	"maps"
	"strings"
)

const (
	maxTitleLen   = 256
	redactedValue = "[REDACTED]"
)

var sensitiveKeys = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"authorization",
	"cookie",
	"api_key",
	"apikey",
	"access_key",
	"private_key",
	"credit_card",
	"cvv",
	"ssn",
}

// SanitizeTitle strips query strings and caps length so secrets in URLs or huge strings
// never bloat or leak through Watch entries.
func SanitizeTitle(title string) string {
	if idx := strings.IndexByte(title, '?'); idx >= 0 {
		title = title[:idx]
	}
	if len(title) > maxTitleLen {
		return title[:maxTitleLen] + "…"
	}
	return title
}

// RedactMeta returns a cloned metadata map with sensitive keys recursively masked.
func RedactMeta(meta map[string]any) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]any, len(meta))
	for k, v := range meta {
		if isSensitiveKey(k) {
			out[k] = redactedValue
			continue
		}
		if nested, ok := v.(map[string]any); ok {
			out[k] = RedactMeta(nested)
			continue
		}
		out[k] = v
	}
	return out
}

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, s := range sensitiveKeys {
		if strings.Contains(lk, s) {
			return true
		}
	}
	return false
}

func cloneMeta(m map[string]any) map[string]any {
	if len(m) == 0 {
		return nil
	}
	return maps.Clone(m)
}
