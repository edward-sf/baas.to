package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/living-metal/bronze/internal/api"
)

func newOpenAPICmd() *cobra.Command {
	var outPath string

	cmd := &cobra.Command{
		Use:   "openapi",
		Short: "Export the Huma-generated OpenAPI 3.1 specification as JSON",
		RunE: func(cmd *cobra.Command, _ []string) error {
			srv := api.New(api.Options{})
			spec, err := srv.OpenAPIJSON()
			if err != nil {
				return err
			}

			if outPath == "" {
				_, err = cmd.OutOrStdout().Write(spec)
				return err
			}

			cleanPath := filepath.Clean(outPath)
			if err := os.MkdirAll(filepath.Dir(cleanPath), 0o750); err != nil {
				return fmt.Errorf("create output directory: %w", err)
			}
			if err := os.WriteFile(cleanPath, spec, 0o600); err != nil {
				return fmt.Errorf("write openapi spec: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&outPath, "out", "", "Write OpenAPI JSON to file instead of stdout")
	return cmd
}
