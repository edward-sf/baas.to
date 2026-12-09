package probe

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// NamedCheck pairs a dependency name with its readiness check function.
type NamedCheck struct {
	Name  string
	Check func(ctx context.Context) error
}

// CompositeChecker runs one or more named readiness checks within a single overall
// timeout budget and fails closed if any dependency is unhealthy.
type CompositeChecker struct {
	checks  []NamedCheck
	timeout time.Duration
}

// NewCompositeChecker constructs a CompositeChecker with the given overall timeout budget.
func NewCompositeChecker(timeout time.Duration, checks ...NamedCheck) *CompositeChecker {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &CompositeChecker{
		checks:  slices.Clone(checks),
		timeout: timeout,
	}
}

// Ready returns nil only if at least one check is registered and every check succeeds
// within the shared overall timeout budget.
func (c *CompositeChecker) Ready(ctx context.Context) error {
	if c == nil || len(c.checks) == 0 {
		return errors.New("no readiness checks configured")
	}
	checkCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	for _, item := range c.checks {
		if item.Check == nil {
			return fmt.Errorf("%s check is nil", item.Name)
		}
		if err := item.Check(checkCtx); err != nil {
			return fmt.Errorf("%s not ready: %w", item.Name, err)
		}
	}
	return nil
}
