# CLAUDE.md

@AGENTS.md

## Claude Code Notes

- Treat `AGENTS.md` (imported above) as the single source of truth for Bronze (`github.com/living-metal/bronze`) architecture, financial/security invariants, and git/PR conventions.
- Before editing schema or worker code, review `docs/PRODUCT.md`, `docs/ROADMAP.md`, and `docs/adr/0001-go-pgx-river-stack.md` to ensure alignment with the active `v1.0.0` Milestone sub-issue.
- Keep PRs tightly scoped to a single sub-issue, link `Closes #<number>`, and when touching Go code verify `go test -race ./...` and `golangci-lint run` pass before pushing.
