// Command baas is the unified single-binary entrypoint for the baas.to financial webhook hub.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/edward-sf/baas.to/internal/cli"
)

func main() {
	if err := cli.NewRootCmd().ExecuteContext(context.Background()); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
