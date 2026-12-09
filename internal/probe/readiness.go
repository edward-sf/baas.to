package probe

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// NamedCheck pairs a dependency name with its readiness check function.
type NamedCheck struct {
	Name  string
	Check func(ctx context.Context) error
}

// CompositeChecker runs one or more named readiness checks sequentially with a
// bounded per-check timeout and fails closed if any dependency is unhealthy.
type CompositeChecker struct {
	checks  []NamedCheck
	timeout time.Duration
}

// NewCompositeChecker constructs a CompositeChecker with the given per-check timeout.
func NewCompositeChecker(timeout time.Duration, checks ...NamedCheck) *CompositeChecker {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &CompositeChecker{
		checks:  checks,
		timeout: timeout,
	}
}

// Ready returns nil only if at least one check is registered and every check succeeds.
func (c *CompositeChecker) Ready(ctx context.Context) error {
	if c == nil || len(c.checks) == 0 {
		return errors.New("no readiness checks configured")
	}
	for _, item := range c.checks {
		if item.Check == nil {
			return fmt.Errorf("%s check is nil", item.Name)
		}
		checkCtx, cancel := context.WithTimeout(ctx, c.timeout)
		err := item.Check(checkCtx)
		cancel()
		if err != nil {
			return fmt.Errorf("%s not ready: %w", item.Name, err)
		}
	}
	return nil
}
