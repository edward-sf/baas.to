# ADR-0001: Adopt Go, `pgx/v5`, River, and Embedded Vite SPA

- **Status:** Accepted
- **Date:** 2026-12-08
- **Decision Makers:** `@edward-sf`

---

## Context

The initial repository seed proposed a Python stack (FastAPI + Celery/Redis + Supabase Postgres) with a Next.js web dashboard. Before scaffolding `v0.1.0`, we conducted an architectural review and benchmarked our design against five production open-source webhook and fintech infrastructure projects (**Svix**, **Convoy**, **Formance**, **Blnk**, and **Lago**).

That review exposed several structural issues in the initial stack:

1. **Sync/async split-brain in Python/Celery:** FastAPI, async SQLAlchemy, and `httpx.AsyncClient` are `asyncio`-native, whereas Celery's `prefork` pool is synchronous—forcing duplicated DB/HTTP stacks or fragile `asyncio.run()` wrappers that break connection pooling and pin ~60–100 MB OS processes per slow outbound webhook delivery.
2. **Dual-write & broker pitfalls:** Because `Bronze` persists verified `raw_events` to Postgres *before* returning `202 Accepted`, publishing to a separate Redis broker on the ingest hot path creates a dual-write crash window (requiring a stateful Celery Beat reconciliation sweeper) and exposes exponential webhook backoff (>1h) to Redis `visibility_timeout` redelivery races.
3. **Peer convergence on compiled single-binary engines + Postgres:** Across Svix (Rust), Convoy (Go), Formance (Go), and Blnk (Go), four of five peers compile to a single static binary backed by PostgreSQL—eliminating runtime sprawl and delivering predictable tail latency under burst I/O. Both Convoy (`gopartman`) and Lago (`pg_partman`) also highlight the necessity of Postgres table partitioning and PgBouncer hygiene for high-write event tables.
4. **Immutable vs. mutable ledger ambiguity:** A single `ledger_transactions` table cannot simultaneously be append-only and update `status` in place without either violating immutability or double-counting `SUM(amount_minor)` across state transitions and partial refunds.
5. **Next.js SSR overhead:** An API-driven operator console gains nothing from SSR/RSC while adding a second Node.js runtime to self-hosted deployments.

---

## Decision

We adopt the following refined architecture for `Bronze` `v1.0.0`:

1. **Go 1.24+ Single Static Binary (`bronze`):**
   - HTTP management API using `chi` + **`Huma`** (for strict schema validation and automatic OpenAPI 3.1 generation). `POST /v1/ingest/{source_id}` mounts directly on plain `chi` with `http.MaxBytesReader` so HMAC verification inspects exact wire bytes (with its OpenAPI op registered explicitly on Huma).
   - Database access via **`pgx/v5`**, **`sqlc`** (compile-time type-safe SQL with zero ORM overhead on the ingest hot path), and **`goose`** migrations.
   - CLI via **`cobra`** inside the same binary (`bronze serve`, `bronze worker`, `bronze migrate`, `bronze simulate`, `bronze routes apply`, `bronze dlq replay`).
2. **River (`riverqueue/river`) Transactional Postgres Queue:**
   - Isolated in a dedicated **`river` schema** (`rivermigrate` run as `bronze_migrator`, `ALTER DEFAULT PRIVILEGES` granted to `bronze_app`) so `sqlc` and tenant RLS never collide with River's internal tables.
   - Normalization and delivery jobs are enqueued inside the **same `pgx.Tx`** that commits `raw_event_dedup` + `raw_events`, giving true atomic zero-drop durability with zero dual-write and no external broker required for single-node deployments.
   - Insert-only River clients (`Queues: nil`) run in `bronze serve` (no `LISTEN` connection → PgBouncer transaction-pooler safe), while `bronze worker` supports direct connections or `PollOnly: true` behind poolers.
   - Rate-limited deliveries use `river.JobSnooze`; final attempts and open circuit breakers escalate atomically to `dead_letter_events` inside `Worker.Work` Tx 2 (independent of River's `discarded` cleanup).
   - **Valkey / Redis (RESP-compatible) is strictly optional**, used only for multi-node distributed per-route rate limiting and shared circuit-breaker state (with an in-memory fallback for single-node self-hosting).
3. **Provider-Agnostic PostgreSQL 16+ with Role-Separated RLS & Partition-Ready Schema:**
   - Target standard PostgreSQL 16+ with zero vendor lock-in (compatible with self-hosted Postgres, Neon, PlanetScale Postgres, RDS, Cloud SQL, or Supabase—no Supabase-specific extensions, PostgREST, or Auth required).
   - Separate `bronze_migrator` (table owner) and `bronze_app` (`NOBYPASSRLS`, `FORCE ROW LEVEL SECURITY`) roles from `v0.1.0`, enforcing both `app.tenant_id` and `app.environment` via `SELECT set_config(..., $1, true)` inside explicit transactions (and `NULLIF(current_setting(..., true), '')` guards), paired with narrow `SECURITY DEFINER` lookup functions for pre-tenant bootstrap (`source_id`, `api_key_hash`). Delivery workers use a two-transaction sandwich so DB connections are never held across outbound HTTP calls.
   - Separate unpartitioned **`raw_event_dedup`** (`PK (tenant_id, source_id, external_event_id)`) from append-only **`raw_events`** (`PK (created_at, id)` UUIDv7) so `raw_events` can range-partition cleanly without violating PostgreSQL's partition-key uniqueness rule; enforce `UNIQUE (tenant_id, raw_event_id)` on `canonical_events`.
   - Split financial storage into append-only **`ledger_entries`** + materialized **`transactions`** state projection.
   - Baseline AES-256-GCM signing-secret encryption (`key_version`) ships in `v0.1.0`, with rate-limited DB refresh on cached-source HMAC mismatch for zero-downtime multi-node rotation.
4. **Socket-Level SSRF Defense:**
   - Enforce outbound IP allow/deny rules inside Go's **`net.Dialer.Control`** after DNS resolution—calling `addr.Unmap()` and blocking loopback, RFC1918, `IsUnspecified()` (`0.0.0.0`/`::`), link-local, multicast, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), and cloud metadata (`169.254.169.254`)—while setting `Transport.Proxy = nil`, capping response reads with `io.LimitReader`, preserving TLS SNI, and disabling redirects (`http.ErrUseLastResponse`).
5. **Embedded Vite + React + TypeScript + Tailwind SPA (`//go:build embed_ui`):**
   - Built to static assets with an OpenAPI-generated client and gated behind `//go:build embed_ui` so default `go test ./...` and headless `go build` remain 100% Node-free. Production Docker/GoReleaser images build with `-tags embed_ui` (zero Node.js runtime in production). Dashboard authentication stays provider-agnostic (admin API key + generic OIDC / trusted reverse-proxy headers such as Cloudflare Access).

---

## Consequences

### Positive
- **Zero dual-write & zero vendor lock-in:** Self-hosters need only the `bronze` binary (or single Docker image) and any PostgreSQL 16+ instance.
- **High throughput & low memory:** Goroutines handle thousands of concurrent slow outbound webhook deliveries in tens of megabytes of RAM, comfortably targeting `2,000+` sustained / `5,000+` burst webhooks/sec and `<15ms` p95 ingestion latency on co-located Postgres.
- **Cleaner security boundaries:** `net.Dialer.Control`, `crypto/subtle`, `sqlc`, and explicit Postgres RLS roles eliminate entire classes of runtime bugs.
- **Stronger industry alignment:** Matches the Go + PostgreSQL standard established by Convoy, Formance, and Blnk.

### Trade-offs & Mitigations
- **Postgres absorbs queue write load:** River creates `river_job` churn alongside event inserts. Mitigated by UUIDv7 keys, partition-ready event tables, tuned autovacuum, and documenting direct vs. pooled Postgres connection guidance (`pgx.QueryExecModeSimpleProtocol` when behind PgBouncer/transaction poolers).
- **No dynamic Python adapter plugins:** Custom provider adapters are implemented in Go behind the `ProviderAdapter` interface or configured declaratively via the Generic Custom HMAC adapter's JSONPath mappings (zero code required for most custom webhooks).
