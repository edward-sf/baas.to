// Package cli implements the single-binary cobra command tree for bronze.
package cli

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/config"
	"github.com/living-metal/bronze/internal/logging"
)

type rootOptions struct {
	logLevel  string
	logFormat string
}

// NewRootCmd builds the top-level cobra command for the bronze binary.
func NewRootCmd() *cobra.Command {
	opts := &rootOptions{}

	cmd := &cobra.Command{
		Use:           "bronze",
		Short:         "Bronze — Open-source financial webhook hub (Living Metal)",
		Long:          "Bronze (by Living Metal) is a single-binary financial webhook ingestion, canonical ledger, and SSRF-safe fan-out routing engine backed by PostgreSQL 16+ and River.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.PersistentFlags().StringVar(&opts.logLevel, "log-level", "", "Override log level (debug, info, warn, error)")
	cmd.PersistentFlags().StringVar(&opts.logFormat, "log-format", "", "Override log format (json, text)")

	cmd.AddCommand(
		newServeCmd(opts),
		newWorkerCmd(opts),
		newMigrateCmd(opts),
		newOpenAPICmd(),
		newVersionCmd(),
	)

	return cmd
}

func loadConfigAndLogger(opts *rootOptions, out io.Writer) (config.Config, *slog.Logger, error) {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("load config: %w", err)
	}

	if opts.logLevel != "" {
		cfg.LogLevel = opts.logLevel
	}
	if opts.logFormat != "" {
		cfg.LogFormat = opts.logFormat
	}
	if err = cfg.Validate(); err != nil {
		return config.Config{}, nil, fmt.Errorf("validate config: %w", err)
	}

	logger, err := logging.New(out, cfg.LogLevel, cfg.LogFormat)
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("initialize logger: %w", err)
	}

	return cfg, logger, nil
}
