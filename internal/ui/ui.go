// Package ui manages optional embedded web dashboard assets (enabled via -tags embed_ui).
package ui

import "strings"

// IsReservedPath reports whether an HTTP request path belongs to API or operational
// endpoints and must never fall back to the SPA index.html.
func IsReservedPath(path string) bool {
	return path == "/v1" ||
		strings.HasPrefix(path, "/v1/") ||
		path == "/healthz" ||
		path == "/readyz" ||
		path == "/metrics"
}
