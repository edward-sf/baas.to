// Package buildinfo exposes compile-time version metadata for the bronze binary.
package buildinfo

import "fmt"

// Build-time variables populated via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// String returns a human-readable single-line build version string.
func String() string {
	return fmt.Sprintf("bronze %s (commit=%s, built=%s)", Version, Commit, BuildDate)
}
