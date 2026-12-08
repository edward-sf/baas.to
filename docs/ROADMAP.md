# `baas.to` — Roadmap to `v1.0.0`

All work toward General Availability is tracked under the single [**`v1.0.0` GitHub Milestone**](https://github.com/edward-sf/baas.to/milestone/1), organized into **6 vertical phases** (`v0.1.0` → `v1.0.0`) using GitHub Parent Issues (`epic`) and native Sub-Issues.

Each phase ships runnable, tested, documented software rather than disconnected horizontal layers.

```mermaid
flowchart LR
    M1["v0.1.0 (#1)\nIngestion Core & Schema"] --> M2["v0.2.0 (#6)\nCanonical Model & Adapters"]
    M2 --> M3["v0.3.0 (#11)\nFan-Out Router & DLQ"]
    M3 --> M4["v0.4.0 (#16)\nCLI & Security Hardening"]
    M4 --> M5["v0.5.0 (#20)\nLightweight Web Dashboard"]
    M5 --> M6["v1.0.0 (#25)\nLoad Testing, Docs & GA"]
```

---

## Phase 1 — `v0.1.0`: Foundation, Schema & Zero-Drop Ingestion Core ([#1](https://github.com/edward-sf/baas.to/issues/1))

**Goal:** Stand up the core Python/FastAPI/Celery engineering scaffold and a rock-solid, verified webhook ingestion endpoint backed by Supabase Postgres and Redis.

### Sub-Issues
- [#2](https://github.com/edward-sf/baas.to/issues/2) — Scaffold Python/FastAPI/Celery repo, Docker Compose dev stack, and CI pipeline
- [#3](https://github.com/edward-sf/baas.to/issues/3) — Design multi-tenant Supabase Postgres schema, Alembic migrations, and RLS policies
- [#4](https://github.com/edward-sf/baas.to/issues/4) — Implement `POST /v1/ingest/{source_id}` with dual-secret verification and atomic idempotency
- [#5](https://github.com/edward-sf/baas.to/issues/5) — Add Celery reconciliation sweeper, health probes, and structured observability logs

### Exit Criteria
- Valid (`202`), duplicate (`200` idempotent ack), invalid-signature (`401`), expired-timestamp (`401`), and oversized (`413`) webhooks are handled deterministically.
- Zero-drop test passes: killing Redis or the Celery worker during ingestion preserves all accepted events in Postgres and processes them once workers recover.
- CI pipeline (lint, typecheck, unit & integration tests) runs green on every PR.

---

## Phase 2 — `v0.2.0`: Provider Adapters, Canonical Financial Model & Immutable Ledger ([#6](https://github.com/edward-sf/baas.to/issues/6))

**Goal:** Turn raw provider webhooks into normalized, queryable financial events and an immutable transaction record using exact integer minor-unit arithmetic.

### Sub-Issues
- [#7](https://github.com/edward-sf/baas.to/issues/7) — Define pluggable `ProviderAdapter` protocol and adapter registry
- [#8](https://github.com/edward-sf/baas.to/issues/8) — Implement Stripe adapter (Payments, Connect, Treasury) with golden-fixture test suite
- [#9](https://github.com/edward-sf/baas.to/issues/9) — Implement Generic Custom HMAC adapter with declarative JSONPath field mapping
- [#10](https://github.com/edward-sf/baas.to/issues/10) — Implement immutable `canonical_events` & `ledger_transactions` persistence and query APIs

### Exit Criteria
- Golden-fixture test suite covering 25+ real-world Stripe (Payments/Connect/Treasury) and Custom HMAC payloads—including zero-decimal currencies, partial refunds, duplicates, and out-of-order sequences.
- Zero floating-point monetary types anywhere in the codebase (`amount_minor` `BIGINT` + ISO-4217 `CHAR(3)`).
- OpenAPI 3.1 schema cleanly generated and validated for event & transaction read endpoints.

---

## Phase 3 — `v0.3.0`: Fan-Out Routing Engine, Circuit Breakers & DLQ Replay ([#11](https://github.com/edward-sf/baas.to/issues/11))

**Goal:** Reliably deliver canonical (or raw) events to multiple downstream internal services with SSRF protection, rate limiting, circuit breakers, and Dead-Letter Queue (DLQ) replay.

### Sub-Issues
- [#12](https://github.com/edward-sf/baas.to/issues/12) — Add `routes`, `delivery_attempts`, and `dead_letter_events` schema and CRUD APIs
- [#13](https://github.com/edward-sf/baas.to/issues/13) — Build declarative event filter engine and SSRF-safe signed outbound delivery workers
- [#14](https://github.com/edward-sf/baas.to/issues/14) — Implement per-route Redis rate limiting, exponential backoff, and circuit breakers
- [#15](https://github.com/edward-sf/baas.to/issues/15) — Build DLQ inspection and selective/bulk replay API with dry-run preview and chaos tests

### Exit Criteria
- Automated chaos/fault-injection integration tests proving downstream `500`s, `429`s, and timeouts back off cleanly, trip circuit breakers, escalate to DLQ with full traces, and achieve 100% delivery upon replay once recovered.
- Outbound deliveries enforce SSRF protection on resolved DNS IPs and sign payloads with `X-Baas-Signature`.

---

## Phase 4 — `v0.4.0`: Developer CLI (`baas`) & Security Hardening ([#16](https://github.com/edward-sf/baas.to/issues/16))

**Goal:** Deliver a first-class local developer workflow via the `baas` CLI alongside production security hardening for secrets, API keys, and PII.

### Sub-Issues
- [#17](https://github.com/edward-sf/baas.to/issues/17) — Build `baas` CLI for sources, declarative `baas.yaml` route sync, and DLQ operations
- [#18](https://github.com/edward-sf/baas.to/issues/18) — Add `baas simulate` command for signed Stripe/HMAC bursts, duplicates, and out-of-order testing
- [#19](https://github.com/edward-sf/baas.to/issues/19) — Implement envelope encryption for signing secrets, scoped API keys, and PII log scrubbing

### Exit Criteria
- A new developer can go from `git clone` to simulating, inspecting, and replaying Stripe events locally in under 5 minutes.
- Security test suite passes across RLS cross-tenant isolation, SSRF, secret encryption/rotation, scoped API key auth, and PII scrubbing.

---

## Phase 5 — `v0.5.0`: Lightweight Web Dashboard (Observability & Control Plane) ([#20](https://github.com/edward-sf/baas.to/issues/20))

**Goal:** Provide a fast, operator-friendly UI for inspecting financial events, managing sources/routes, and operating the DLQ—strictly consuming the FastAPI Management API.

### Sub-Issues
- [#21](https://github.com/edward-sf/baas.to/issues/21) — Scaffold lightweight web dashboard and overview metrics view
- [#22](https://github.com/edward-sf/baas.to/issues/22) — Build Event & Transaction Explorer with raw vs. canonical side-by-side diff viewer
- [#23](https://github.com/edward-sf/baas.to/issues/23) — Build Delivery Trace & DLQ Workbench with one-click replay and dry-run preview
- [#24](https://github.com/edward-sf/baas.to/issues/24) — Build Sources & Routes management console with secret rotation and test event sender

### Exit Criteria
- Complete operator workflow verified end-to-end in UI: onboard Stripe source → receive/simulate webhook → inspect raw vs. canonical transaction → observe failed delivery → replay from DLQ to success.
- Dashboard runs cleanly as an optional service in `docker-compose.yml`.

---

## Phase 6 — `v1.0.0`: Load Testing, Production Readiness & GA Release ([#25](https://github.com/edward-sf/baas.to/issues/25))

**Goal:** Prove throughput and reliability under realistic load, ship production observability and deployment guides, complete the security audit, and publish `v1.0.0`.

### Sub-Issues
- [#26](https://github.com/edward-sf/baas.to/issues/26) — Build k6/Locust load & chaos benchmark suite and publish throughput report
- [#27](https://github.com/edward-sf/baas.to/issues/27) — Add Prometheus metrics, OpenTelemetry export, and starter Grafana dashboards/alerts
- [#28](https://github.com/edward-sf/baas.to/issues/28) — Publish production deployment guides (Supabase, Docker, Fly/Railway/Helm) and Adapter SDK docs
- [#29](https://github.com/edward-sf/baas.to/issues/29) — Complete `v1.0.0` security audit, release packaging (GHCR + PyPI), and GA tag

### `v1.0.0` GA Release Checklist
- [ ] Zero P0/P1 bugs or unresolved findings across OWASP API Top 10, RLS isolation, and SSRF audits.
- [ ] Load & chaos benchmark suite passes targets (`500+` sustained / `1,500+` burst webhooks/sec, `<50ms` p95 ingestion latency, `0` dropped events) and report published in `docs/benchmarks.md`.
- [ ] Clean upgrade path documented (`v0.5.0` → `v1.0.0-rc.1` → `v1.0.0`).
- [ ] Multi-arch Docker images (`ghcr.io`), PyPI `baas-cli` package, and `v1.0.0` GitHub Release published.

---

## Post-`v1.0.0` Horizons (Future)
- Additional BaaS & open-banking provider adapters (Unit, Increase, Column, Treasury Prime, Adyen, Plaid, Moov).
- Automated cross-provider reconciliation jobs and anomaly alerts (Slack / PagerDuty).
- Hosted multi-region SaaS (`in.baas.to`), SSO/SAML, RBAC, and cold-storage compliance archival (S3/Parquet).
