## Summary
<!-- Briefly describe what this PR changes and why. -->

## Linked Issue
<!-- Use "Closes #<number>" for sub-issues this PR completes, or "Refs #<number>" for partial progress. -->
Closes #

## Type of Change
- [ ] `feat` — New feature or capability
- [ ] `fix` — Bug fix
- [ ] `docs` — Documentation only
- [ ] `refactor` — Code change without behavior change
- [ ] `test` — Tests or fixtures
- [ ] `ci` / `chore` — Tooling, CI, or repo maintenance
- [ ] `security` — Security hardening or vulnerability fix

## Testing & Verification
<!-- Describe how you tested these changes (unit tests, integration tests, manual verification). -->
- [ ] Added/updated automated tests (`go test -race ./...`)
- [ ] Verified locally

## Financial & Security Invariants (Check all that apply)
- [ ] No floating-point arithmetic used for monetary values (`int64` / `BIGINT` minor units + ISO-4217 currency)
- [ ] Tenant isolation / Postgres `FORCE ROW LEVEL SECURITY` preserved under `bronze_app` (`NOBYPASSRLS`)
- [ ] Constant-time signature checks & `net.Dialer.Control` SSRF protections preserved (if touching ingestion/routing)
- [ ] No secrets, real account IDs, or unscrubbed PII in fixtures or logs
- [ ] N/A (docs/chore only)
