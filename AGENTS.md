# AGENTS.md — `bronze` Engineering & Agent Guide

This file is the canonical instruction set for AI coding agents working in `living-metal/bronze` (part of [Living Metal](https://livingmetal.dev)).
Read the architecture and roadmap before making structural changes:
- Product spec & data model: `docs/PRODUCT.md`
- Roadmap & issue map: `docs/ROADMAP.md`
- Stack ADR: `docs/adr/0001-go-pgx-river-stack.md`
- Git/PR conventions: `CONTRIBUTING.md`
- Security invariants: `SECURITY.md`

---

## 1. Architecture Summary & Hard Boundaries

**Bronze** (`github.com/living-metal/bronze`) is an open-source, MIT-licensed **Financial Webhook Hub** shipped as a single Go binary (`bronze`):
- **Backend & CLI:** Go 1.24+, `chi`, `Huma` (OpenAPI 3.1), `pgx/v5`, `sqlc`, `goose`, `cobra`, `log/slog`, OpenTelemetry.
- **Transactional Queue:** **River** (`riverqueue/river`) on PostgreSQL 16+ inside a dedicated `river` schema.
- **Database:** Provider-agnostic **PostgreSQL 16+** (PgBouncer/transaction-pooler compatible).
- **Optional Multi-Node Cache:** Valkey / Redis (RESP-compatible) strictly for distributed per-route rate limits and shared circuit breakers; single-node must always work in-memory with zero external cache.
- **Embedded Dashboard (`v0.5.0`):** Vite + React + TypeScript + Tailwind SPA (`web/`) consuming the Huma OpenAPI client, gated behind `//go:build embed_ui` so default `go test`/`go build` remain Node-free.
- **Forbidden Dependencies:** Do **not** add ORMs (GORM, Ent, sqlx), cloud/vendor-specific Postgres extensions or auth SDKs (e.g., Supabase Auth/PostgREST), or mandatory external brokers (Kafka/RabbitMQ/required Redis).

---

## 2. Non-Negotiable Financial & Security Invariants

Never violate any of the following rules:

### Money & Ledger Integrity
1. **Zero floating-point money:** Store and compute all monetary values as `int64` / PostgreSQL `BIGINT` minor units (`amount_minor`) paired with 3-character ISO-4217 `CHAR(3)` currency codes. Never use `float32`, `float64`, `REAL`, or `DOUBLE PRECISION` for amounts. When decoding untyped/dynamic JSON (e.g., Custom HMAC JSONPath mappings), always use `json.NewDecoder` with `dec.UseNumber()` (or typed `int64`/`json.Number` structs)—never unmarshal amounts into `map[string]any` where Go coerces numbers to `float64`.
2. **Append-only vs. projected state:**
   - `raw_events`, `canonical_events`, and `ledger_entries` are strictly `INSERT`-only (enforced by DB grants on `bronze_app` and immutability triggers).
   - `transactions` is the materialized current-state projection updated atomically under `SELECT ... FOR UPDATE` with monotonic state-rank guards (terminal states `settled`/`reversed` never regress; partial refunds/disputes accumulate).
3. **Partition-safe global deduplication:**
   - Do **not** add `UNIQUE (tenant_id, source_id, external_event_id)` directly on partitioned `raw_events` (PostgreSQL requires unique indexes on partitioned tables to include the partition key `created_at`, which breaks idempotency).
   - Always deduplicate via the narrow, unpartitioned `raw_event_dedup` table (`PK (tenant_id, source_id, external_event_id)`) in the **same `pgx.Tx`** as `INSERT INTO raw_events` (`PK (created_at, id)` UUIDv7) and `riverClient.InsertTx`.
4. **At-least-once normalization safety:** Enforce `UNIQUE (tenant_id, raw_event_id)` on `canonical_events` and perform `canonical_events` + `ledger_entries` + `transactions` projection + fan-out `river.InsertManyTx` in one transaction.

### PostgreSQL RLS, Role Separation & River
5. **Role separation & mandatory RLS testing:** Every tenant-scoped table MUST carry both `tenant_id` and `environment` (`sandbox` | `live`) and enable `FORCE ROW LEVEL SECURITY`. `bronze_migrator` owns tables and runs `goose` + `rivermigrate`; `bronze_app` (`NOBYPASSRLS`, `NOSUPERUSER`) is used by API and workers. RLS integration tests MUST connect as `bronze_app` (never `postgres` superuser or `bronze_migrator`) and verify fail-closed behavior on unset context, cross-tenant isolation, and cross-environment (`sandbox` vs. `live`) isolation.
6. **Setting RLS context in Go:** Never use `SET LOCAL app.tenant_id = $1` (Postgres utility `SET` does not accept `$1` bind parameters). Always run `SELECT set_config('app.tenant_id', $1, true)` and `SELECT set_config('app.environment', $2, true)` inside an explicit transaction. RLS policies must guard resets with `NULLIF(current_setting(..., true), '')`.
7. **Pre-auth bootstrap:** Resolve `source_id` (inbound ingest) and `api_key_hash` (API auth) through narrow `SECURITY DEFINER` Postgres functions with locked `search_path = pg_catalog, public`—never grant `BYPASSRLS` to `bronze_app`.
8. **River isolation, transactional enqueue & PgBouncer safety:** Keep River tables in the dedicated `river` schema (excluded from tenant RLS, with `ALTER DEFAULT PRIVILEGES` granted to `bronze_app`). Always use `InsertTx` / `InsertManyTx` on transactional paths (never out-of-band `Insert`), and never rename persisted `JobArgs.Kind()` strings. Use insert-only River clients (`Queues: nil`) in `bronze serve`, support `PollOnly: true` for `bronze worker`, and support `pgx.QueryExecModeSimpleProtocol` when behind PgBouncer/transaction poolers.
9. **Two-transaction sandwich for outbound HTTP:** Never hold a `pgx.Tx` or DB connection open across an outbound HTTP webhook call. Use Short Tx 1 (load route/payload/secret) → HTTP call → Short Tx 2 (record `delivery_attempts` / escalate `dead_letter_events`).
10. **Atomic DLQ & circuit breakers:** Never rely on River's `discarded` retention as the DLQ, and never snooze-loop open circuit breakers. Use `river.JobSnooze` for rate limits / `429 Retry-After`; on final attempt, non-retryable `4xx`, or open circuit breaker, atomically commit `delivery_attempts` + `dead_letter_events` inside `Worker.Work` Tx 2 and complete/cancel the River job cleanly (do not return a retryable error).

### HTTP Ingestion, Crypto & SSRF
11. **Exact raw-body verification & replay protection:** Mount `POST /v1/ingest/{source_id}` on plain `chi` (outside Huma's JSON binder) wrapped in `http.MaxBytesReader` so HMAC signatures verify exact wire bytes and oversized requests fail with `413` before buffering. Register its OpenAPI operation manually on Huma. Enforce timestamp replay-window tolerance (`401` on expired timestamps) and support dual-secret rotation with rate-limited DB refresh on cached-source HMAC mismatch.
12. **Constant-time crypto, encrypted secrets & PII hygiene:** Always use `crypto/subtle.ConstantTimeCompare` for signature/token verification. Encrypt stored signing secrets with AES-256-GCM (`key_version`) from `v0.1.0`; store API keys (`brz_live_...`/`brz_test_...`) as salted hashes with explicit scopes (`admin`, `read`, `ingest`, `replay`). Never log raw webhook bodies, authorization/signature headers, plaintext secrets, or unscrubbed PII (implement `slog.LogValuer` redaction on credential structs).
13. **DNS-rebinding-proof SSRF defense & outbound signing:** Enforce outbound IP filtering inside `net.Dialer.Control` (accepting only `tcp4`/`tcp6`, preserving TLS SNI): parse with `netip.ParseAddrPort`, call `addr.Unmap()`, and block loopback, RFC1918, `IsUnspecified()` (`0.0.0.0`/`::`), link-local, multicast, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), and cloud metadata (`169.254.169.254`). Set `http.Transport.Proxy = nil`, disable redirects (`http.ErrUseLastResponse`), cap response body reads with `io.LimitReader`, and sign deliveries with `X-Bronze-Signature`, `X-Bronze-Timestamp`, `X-Bronze-Delivery-Id`, and `X-Bronze-Idempotency-Key`. Keep any loopback test override strictly confined to test-only constructors (never a production default or route setting) and maintain dedicated SSRF tests against the real dialer.
14. **Synthetic fixtures only:** Never commit real Stripe/BaaS account IDs, live/test secrets (`whsec_...`, `sk_...`), or real PII into tests or golden fixtures.

---

## 3. Go, SQL, Codegen & Monorepo Discipline

- **Never hand-edit generated files:** Do not manually edit `sqlc`-generated Go files or OpenAPI-generated specs/clients; update the source SQL queries or Huma handlers and regenerate.
- **Never mutate merged migrations:** Always add a new sequential `goose` migration file; every new tenant-scoped table migration must define `tenant_id`, `environment`, `FORCE ROW LEVEL SECURITY` policies, and explicit `bronze_app` grants (`INSERT`-only + trigger if append-only).
- **Go runtime hygiene:** Always propagate caller `ctx` (never `context.Background()` in handlers/workers), never spawn unmanaged `go func()` goroutines in handlers/workers (use River for durable async work), set explicit timeouts on HTTP servers (`ReadHeaderTimeout`, etc.) and clients, always `defer tx.Rollback(ctx)` and `defer rows.Close()` + check `rows.Err()`, and use parameterized SQL (`sqlc`/`$1`) exclusively.
- **Node-free Go builds & SPA routing:** Gate `//go:embed` SPA assets behind `//go:build embed_ui` with a `!embed_ui` stub so default `go test -race ./...` and `go build ./...` remain 100% Node.js-free. SPA fallback routing (`index.html`) must strictly exclude `/v1/*`, `/healthz`, `/readyz`, and `/metrics`.
- **Verification before pushing Go PRs:** Run `golangci-lint run` and `go test -race ./...` before opening or updating any PR touching Go code.

---

## 4. Git, Branching & PR Workflow

- **Never push directly to `main`** (`Protect main` ruleset is active).
- **Branch naming (enforced by `PR Conventions` CI — lowercase only):**
  - Format: `<type>/<issue-number>-<short-kebab-summary>` (or `<type>/<short-kebab-summary>` for un-issued chores); slug must match `[a-z0-9][a-z0-9._-]*`.
  - Allowed branch prefixes: `feat/`, `fix/`, `docs/`, `chore/`, `refactor/`, `test/`, `ci/`, `perf/`, `security/`, `release/`.
- **PR titles (enforced by `PR Conventions` CI — lowercase scope):**
  - Format: `<type>(<optional-lowercase-scope>): <imperative summary>` (`!` allowed before `:` for breaking changes).
  - Allowed PR title types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `perf`, `security`, `build`, `revert` (**note:** `release` is valid for branch names only; `build`/`revert` are valid for PR titles only).
- **Issue linkage:** Reference the relevant sub-issue under Milestone `v1.0.0` using `Closes #<number>` (or `Refs #<number>`).
- **Repo security:** Never commit `.env` files or secrets (`gitleaks` and GitHub Push Protection are active).
