// Package migrations embeds the sequential goose SQL migrations for the bronze binary.
package migrations

import "embed"

// FS contains all embedded goose SQL migration files.
//
//go:embed *.sql
var FS embed.FS
