//go:build !embed_ui

package ui

import "net/http"

// Enabled reports whether embedded dashboard assets were compiled into this binary.
func Enabled() bool {
	return false
}

// Handler returns nil when built without -tags embed_ui so default Go builds
// and tests remain 100% Node.js-free.
func Handler() http.Handler {
	return nil
}
