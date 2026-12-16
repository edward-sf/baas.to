// Command bronze is the unified single-binary entrypoint for the Bronze financial webhook hub.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/living-metal/bronze/internal/cli"
)

func main() {
	if err := cli.NewRootCmd().ExecuteContext(context.Background()); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
