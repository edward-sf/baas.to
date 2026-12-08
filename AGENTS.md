# AGENTS.md — `baas.to` Engineering & Agent Guide

This file is the canonical instruction set for AI coding agents working in `edward-sf/baas.to`.
Read the architecture and roadmap before making structural changes:
- Product spec & data model: `docs/PRODUCT.md`
- Roadmap & issue map: `docs/ROADMAP.md`
- Stack ADR: `docs/adr/0001-go-pgx-river-stack.md`
- Git/PR conventions: `CONTRIBUTING.md`
- Security invariants: `SECURITY.md`

---

## 1. Architecture Summary

`baas.to` is an open-source, MIT-licensed **Financial Webhook Hub** shipped as a single Go binary (`baas`):
- **Backend & CLI:** Go 1.24+, `chi`, `Huma` (OpenAPI 3.1), `pgx/v5`, `sqlc`, `goose`, `cobra`, `log/slog`, OpenTelemetry.
- **Transactional Queue:** **River** (`riverqueue/river`) on PostgreSQL 16+ inside a dedicated `river` schema.
- **Database:** Provider-agnostic **PostgreSQL 16+** (zero vendor lock-in; PgBouncer/transaction-pooler compatible).
- **Optional Multi-Node Cache:** Valkey / Redis (RESP-compatible) strictly for distributed per-route rate limits and shared circuit breakers; single-node runs in-memory with zero external cache.
- **Embedded Dashboard (`v0.5.0`):** Vite + React + TypeScript + Tailwind SPA (`web/`) consuming the Huma OpenAPI client, embedded via `//go:build embed_ui` so default `go test`/`go build` remain Node-free.

---

## 2. Non-Negotiable Financial & Security Invariants

Never violate any of the following rules:

### Money & Ledger Integrity
1. **Zero floating-point money:** Store and compute all monetary values as `int64` / PostgreSQL `BIGINT` minor units (`amount_minor`) paired with 3-character ISO-4217 `CHAR(3)` currency codes. Never use `float32`, `float64`, `REAL`, or `DOUBLE PRECISION` for amounts.
2. **Append-only vs. projected state:**
   - `raw_events`, `canonical_events`, and `ledger_entries` are strictly `INSERT`-only (enforced by DB grants on `baas_app` and immutability triggers).
   - `transactions` is the materialized current-state projection updated atomically under `SELECT ... FOR UPDATE` with monotonic state-rank guards (terminal states `settled`/`reversed` never regress; partial refunds/disputes accumulate).
3. **Partition-safe global deduplication:**
   - Do **not** add `UNIQUE (tenant_id, source_id, external_event_id)` directly on partitioned `raw_events` (PostgreSQL requires unique indexes on partitioned tables to include the partition key `created_at`, which breaks idempotency).
   - Always deduplicate via the narrow, unpartitioned `raw_event_dedup` table (`PK (tenant_id, source_id, external_event_id)`) in the **same `pgx.Tx`** as `INSERT INTO raw_events` (`PK (created_at, id)` UUIDv7) and `riverClient.InsertTx`.
4. **At-least-once normalization safety:** Enforce `UNIQUE (tenant_id, raw_event_id)` on `canonical_events` and perform `canonical_events` + `ledger_entries` + `transactions` projection + fan-out `river.InsertManyTx` in one transaction.

### PostgreSQL RLS, Role Separation & River
5. **Role separation:** `baas_migrator` owns tables and runs `goose` + `rivermigrate`; `baas_app` (`NOBYPASSRLS`, `NOSUPERUSER`) is used by API and workers. Every tenant-scoped table MUST have `FORCE ROW LEVEL SECURITY`.
6. **Setting RLS context in Go:** Never use `SET LOCAL app.tenant_id = $1` (Postgres utility `SET` does not accept `$1` bind parameters). Always run `SELECT set_config('app.tenant_id', $1, true)` and `SELECT set_config('app.environment', $2, true)` inside an explicit transaction. RLS policies must use `NULLIF(current_setting(..., true), '')`.
7. **Pre-auth bootstrap:** Resolve `source_id` (inbound ingest) and `api_key_hash` (API auth) through narrow `SECURITY DEFINER` Postgres functions with locked `search_path = pg_catalog, public`—never grant `BYPASSRLS` to `baas_app`.
8. **River isolation & PgBouncer safety:** Keep River tables in the dedicated `river` schema (excluded from tenant RLS, with `ALTER DEFAULT PRIVILEGES` granted to `baas_app`). Use insert-only River clients (`Queues: nil`) in `baas serve`, and support `PollOnly: true` for `baas worker` when behind a transaction pooler.
9. **Two-transaction sandwich for outbound HTTP:** Never hold a `pgx.Tx` or DB connection open across an outbound HTTP webhook call. Use Short Tx 1 (load route/payload/secret) → HTTP call → Short Tx 2 (record `delivery_attempts` / escalate `dead_letter_events`).
10. **Atomic DLQ & circuit breakers:** Never rely on River's `discarded` retention as the DLQ, and never snooze-loop open circuit breakers. Use `river.JobSnooze` for rate limits / `429 Retry-After`; escalate directly to `dead_letter_events` inside `Worker.Work` Tx 2 on final attempt or open circuit breaker.

### HTTP Ingestion, Crypto & SSRF
11. **Exact raw-body verification:** Mount `POST /v1/ingest/{source_id}` on plain `chi` (outside Huma's JSON binder) wrapped in `http.MaxBytesReader` so HMAC signatures verify exact wire bytes and oversized requests fail with `413` before buffering. Register its OpenAPI operation manually on Huma.
12. **Constant-time crypto & encrypted secrets:** Always use `crypto/subtle.ConstantTimeCompare` for signature/token verification. Encrypt stored signing secrets with AES-256-GCM (`key_version`) from `v0.1.0`; never log plaintext secrets or unscrubbed PII.
13. **DNS-rebinding-proof SSRF defense:** Enforce outbound IP filtering inside `net.Dialer.Control` (accepting only `tcp4`/`tcp6`): parse with `netip.ParseAddrPort`, call `addr.Unmap()`, and block loopback, RFC1918, `IsUnspecified()` (`0.0.0.0`/`::`), link-local, multicast, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), and cloud metadata (`169.254.169.254`). Set `http.Transport.Proxy = nil`, disable redirects (`http.ErrUseLastResponse`), and cap response body reads with `io.LimitReader`.
14. **Synthetic fixtures only:** Never commit real Stripe/BaaS account IDs, live/test secrets (`whsec_...`, `sk_...`), or real PII into tests or golden fixtures.

---

## 3. Build, Test & Monorepo Discipline

- Keep `go test -race ./...` and `go build ./...` 100% Node.js-free by gating `//go:embed` SPA assets behind `//go:build embed_ui` with a `!embed_ui` stub.
- SPA fallback routing (`index.html`) must strictly exclude `/v1/*`, `/healthz`, `/readyz`, and `/metrics`.
- Run `golangci-lint run` and `go test -race ./...` before opening or updating any Go PR.
- Keep `sqlc` generated code and OpenAPI 3.1 snapshots strictly in sync with SQL migrations and Huma handlers.

---

## 4. Git, Branching & PR Workflow

- **Never push directly to `main`** (`Protect main` ruleset is active).
- **Branch naming (enforced by `PR Conventions` CI):**
  - `<type>/<issue-number>-<short-kebab-summary>` (or `<type>/<short-kebab-summary>` for un-issued chores)
  - Allowed prefixes: `feat/`, `fix/`, `docs/`, `chore/`, `refactor/`, `test/`, `ci/`, `perf/`, `security/`, `release/`
- **PR titles (enforced by `PR Conventions` CI):** Conventional Commits (`<type>(<optional-scope>): <imperative summary>`).
- **Issue linkage:** Reference the relevant sub-issue under Milestone `v1.0.0` using `Closes #<number>` (or `Refs #<number>`).
- **Repo security:** Never commit `.env` files or secrets (`gitleaks` and GitHub Push Protection are active).
