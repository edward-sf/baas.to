# Contributing & DevOps Conventions

Welcome to **Bronze** (`github.com/living-metal/bronze`)! This document establishes the repository workflow, branch naming, commit conventions, and branch protection standards used to take Bronze cleanly to `v1.0.0` and beyond.

---

## 1. Branch Protection (`main`)

The `main` branch is protected by an active GitHub Repository Ruleset (**Protect main**):

- **Pull Requests required:** Direct pushes to `main` are blocked; every change lands via a PR.
- **Linear history enforced:** Merge commits are disabled; **Squash & Merge** is the default (using the PR title as the commit subject), with Rebase & Merge available when multi-commit history is intentional.
- **Force pushes & deletions blocked:** `main` cannot be force-pushed or deleted.
- **Required status checks:** All required CI checks (starting with `PR Conventions`, and expanding to `golangci-lint`, `go test -race`, and `gitleaks` in `v0.1.0`) must pass on an up-to-date branch before merging.
- **Conversation resolution:** All PR review threads must be resolved prior to merge.
- **Auto-delete head branches:** Merged PR branches are deleted automatically on GitHub.

---

## 2. Branch Naming Convention

All feature and maintenance branches must follow:

```text
<type>/<issue-number>-<short-kebab-summary>
```

For small maintenance or documentation tasks without a dedicated issue, `<issue-number>-` may be omitted:

```text
<type>/<short-kebab-summary>
```

### Allowed Prefixes (`<type>`)

| Prefix | Purpose | Example |
| :--- | :--- | :--- |
| `feat/` | New user-facing feature or capability | `feat/8-stripe-treasury-adapter` |
| `fix/` | Bug fix | `fix/34-idempotency-race-condition` |
| `docs/` | Documentation-only changes | `docs/product-roadmap-and-devops` |
| `chore/` | Tooling, dependencies, repo hygiene | `chore/bump-pgx-v5` |
| `refactor/` | Code restructuring without behavior change | `refactor/extract-hmac-verifier` |
| `test/` | Adding or improving tests / fixtures | `test/stripe-out-of-order-fixtures` |
| `ci/` | GitHub Actions and automation workflows | `ci/add-k6-benchmark-job` |
| `perf/` | Performance and throughput improvements | `perf/cache-source-secrets` |
| `security/` | Security fixes, encryption, RLS, SSRF hardening | `security/block-dns-rebinding` |
| `release/` | Release preparation branches | `release/v0.1.0` |

> Automated dependency bots (`dependabot/*`, `renovate/*`) are automatically exempted by CI.

---

## 3. Commit Messages & PR Titles (Conventional Commits)

PR titles and squash commit messages must follow [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional-scope>): <concise imperative summary>
```

**Examples:**
- `feat(ingest): add dual-secret Stripe signature verification`
- `fix(ledger): prevent settled transactions from regressing on out-of-order events`
- `docs: add product specification and v1.0.0 roadmap`
- `security(router): enforce CIDR denylist inside net.Dialer.Control`
- `ci: enforce Conventional Commit PR titles and branch names`

Allowed types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `perf`, `security`, `build`, `revert`.
Use `!` before `:` (e.g., `feat(api)!: ...`) for breaking changes.

> **Enforced automatically:** The `PR Conventions` GitHub Actions workflow validates both the branch name and PR title on every pull request.

---

## 4. Issue & Milestone Workflow

All pre-GA work is tracked under the single **`v1.0.0`** GitHub Milestone:

- **`[v0.N.0]` Parent Issues (`epic`):** Track each vertical release phase and its exit criteria.
- **Sub-Issues:** Linked natively under their parent phase issue. Each sub-issue should map cleanly to 1–2 focused pull requests.
- **Linking PRs:** Reference the sub-issue in your PR description using `Closes #<number>` (so merging closes the sub-issue automatically and updates parent progress).

---

## 5. Pull Request Checklist

Before requesting review or merging a PR, verify:

1. Branch name and PR title pass the `PR Conventions` check.
2. PR links the relevant issue (`Closes #N` or `Refs #N`).
3. **Financial & Security Invariants** (when touching application code):
   - No floating-point types used for money (`int64` / `BIGINT` minor units + ISO-4217 `currency` only).
   - Tenant-scoped tables include `tenant_id`, `environment`, and `FORCE ROW LEVEL SECURITY` tested under the `bronze_app` (`NOBYPASSRLS`) role.
   - All cryptographic comparisons use constant-time equality (`crypto/subtle.ConstantTimeCompare`).
   - Outbound HTTP clients use the `net.Dialer.Control` SSRF guard and disable redirects.
   - No raw secrets, real account IDs, or unscrubbed PII in fixtures or logs.
4. Tests cover both happy paths and failure/edge cases (duplicates, out-of-order events, retries) and pass `go test -race ./...`.

---

## 6. Versioning & Releases

**Bronze** follows [Semantic Versioning 2.0.0](https://semver.org/):

- `v0.1.0` – `v0.5.0`: Vertical pre-GA milestones leading to feature completion.
- `v1.0.0-rc.1`: Feature-complete release candidate for load testing and security audit sign-off.
- `v1.0.0`: General Availability release with backwards-compatibility guarantees for the ingestion API, canonical schema, and Go `ProviderAdapter` interface.
