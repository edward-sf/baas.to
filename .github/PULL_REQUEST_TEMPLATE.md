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
- [ ] Added/updated automated tests
- [ ] Verified locally

## Financial & Security Invariants (Check all that apply)
- [ ] No floating-point arithmetic used for monetary values (`amount_minor` integers + ISO-4217 currency)
- [ ] Tenant isolation / Postgres RLS preserved (if touching DB/queries)
- [ ] Timing-safe signature checks & SSRF protections preserved (if touching ingestion/routing)
- [ ] No secrets or unscrubbed PII logged
- [ ] N/A (docs/chore only)
