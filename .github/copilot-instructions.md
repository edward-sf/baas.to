# GitHub Copilot Instructions — `baas.to`

Follow `AGENTS.md` at the repository root as the canonical engineering specification.

## Critical Reminders
- **Stack:** Go 1.24+, `chi`, `Huma` (OpenAPI 3.1), `pgx/v5`, `sqlc`, `goose`, **River** (isolated `river` schema), provider-agnostic **PostgreSQL 16+**, optional Valkey/Redis, and Vite + React + TypeScript SPA (`//go:build embed_ui`).
- **Money:** Use `int64` / `BIGINT` minor units (`amount_minor`) + ISO-4217 `CHAR(3)` only—never floats.
- **Immutability & Idempotency:** Deduplicate inbound webhooks via unpartitioned `raw_event_dedup` in the same `pgx.Tx` as append-only `raw_events` (`PK (created_at, id)` UUIDv7) and River enqueue. Keep `canonical_events` (`UNIQUE (tenant_id, raw_event_id)`) and `ledger_entries` strictly `INSERT`-only; update `transactions` projection under `SELECT ... FOR UPDATE`.
- **RLS & Pooling:** Separate `baas_migrator` and `baas_app` (`NOBYPASSRLS`, `FORCE ROW LEVEL SECURITY`). Set tenant/env context via `SELECT set_config('app.tenant_id', $1, true)` and `SELECT set_config('app.environment', $2, true)` inside explicit transactions—never hold a transaction across outbound HTTP calls.
- **Security:** Plain `chi` + `http.MaxBytesReader` on `POST /v1/ingest/{source_id}`; `crypto/subtle.ConstantTimeCompare`; AES-256-GCM encrypted signing secrets; `net.Dialer.Control` SSRF guard (`addr.Unmap()`, block RFC1918/loopback/`IsUnspecified`/NAT64/CGNAT/metadata, `Proxy: nil`, `io.LimitReader`, `http.ErrUseLastResponse`); 100% synthetic test fixtures.
- **PRs:** Use Conventional Commit PR titles and `<type>/<issue>-<slug>` branch names to satisfy the `PR Conventions` check.
