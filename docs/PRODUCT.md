# `baas.to` — Product Specification

> **`baas.to` — The Open-Source Financial Webhook Hub.**
> *BaaS to your stack: zero-drop webhook ingestion, canonical transaction normalization, immutable Postgres ledger recording, and reliable fan-out routing for embedded finance—shipped as a single Go binary.*

---

## 1. Problem Statement

Every team integrating payment gateways or Banking-as-a-Service (BaaS) APIs rebuilds the same fragile webhook infrastructure:

1. **Traffic spikes drop financial events:** Card-swipe surges, payout batches, and provider retry storms saturate application APIs, causing `5xx` timeouts and dropped or delayed money movement updates.
2. **Generic webhook proxies don't speak finance:** General-purpose routers treat payloads as opaque JSON blobs. They solve HTTP retries, but leave engineering teams to implement idempotent financial state transitions, exact minor-unit currency normalization, out-of-order reconciliation, and immutable audit trails.
3. **Vendor schema fragmentation leaks everywhere:** Even inside a single provider (e.g., Stripe Payments vs. Connect vs. Treasury), payload schemas vary widely. Adding a second BaaS or payment vendor forces every downstream microservice to learn a new dialect.
4. **Incident recovery is error-prone:** When a consumer deploys a bug or suffers downtime, selectively replaying only affected transactions—without double-crediting accounts—requires an immutable raw + canonical event log and a structured Dead-Letter Queue (DLQ).

---

## 2. Target Users

- **Embedded finance & fintech engineering teams** building on Stripe (Payments, Connect, Treasury) and BaaS/banking APIs who want a battle-tested webhook ingestion, normalization, and audit layer out of the box.
- **Platform & backend engineers** who need one canonical financial event stream fanning out reliably to multiple internal services (core ledger, fraud/risk, accounting sync, notifications, analytics).
- **Startups & solo founders** self-hosting a single static binary against any PostgreSQL 16+ database (with zero extra broker dependencies required) who want production-grade reliability without maintaining custom webhook plumbing.

---

## 3. Product Model (Open-Core Strategy)

`baas.to` is built **open-core** under the MIT license. The self-hostable engine is multi-tenant by design so the same core binary can also power a hosted SaaS at `baas.to`.

| Layer | MIT Open-Source Core (`v1.0.0`) | Future Hosted Cloud / Commercial (`post-v1.0.0`) |
| :--- | :--- | :--- |
| **Ingestion & Queueing** | Single Go binary (`chi` + `Huma`), `pgx/v5` + River transactional Postgres queue, zero-drop persistence, dual-secret rotation | Managed multi-region HA endpoints (`in.baas.to`), autoscaling burst capacity |
| **Provider Adapters** | **Stripe** (Payments, Connect, Treasury) + **Generic Custom HMAC** (declarative JSONPath) + open Go `ProviderAdapter` interface | Managed enterprise connector pack (Unit, Increase, Column, Treasury Prime, Adyen, Plaid) |
| **Canonical Ledger** | Append-only `raw_events`, `canonical_events`, `ledger_entries` + projected `transactions` in PostgreSQL 16+ with RLS | Cross-provider reconciliation jobs, Slack/PagerDuty anomaly alerts, S3-compatible / Parquet cold archival |
| **Routing & DLQ** | Filter-based fan-out, SSRF-proof outbound HMAC signing, rate limiting (in-memory or optional Valkey/Redis), circuit breakers, DLQ + replay | Cross-region failover routing, programmable transformations |
| **Interfaces** | REST/OpenAPI 3.1 API, single `baas` CLI binary, embedded Vite + React SPA dashboard | Team SSO/SAML, granular RBAC, SOC 2 / PCI-DSS audit export packs, usage-based billing |

---

## 4. Five Non-Negotiable Financial Guarantees

1. **Atomic Zero-Drop Ingestion (No Dual-Write):** Cryptographic signature verification, idempotent `raw_events` persistence (`UNIQUE (tenant_id, source_id, external_event_id)`), and **River** job insertion happen inside the **exact same Postgres transaction** before returning `202 Accepted`. There is no separate broker dual-write window between database commit and queue publish.
2. **Exact Integer Money Arithmetic:** All monetary amounts are stored as `BIGINT` minor currency units (`amount_minor`, e.g., `1999` with `USD` = $19.99) alongside `CHAR(3)` ISO-4217 currency codes. Floating-point types (`float32`/`float64`/`DOUBLE PRECISION`) are prohibited across the entire pipeline.
3. **Strict Idempotency & Out-of-Order Resilience:** Duplicate webhook deliveries return clean idempotent acknowledgments (`200 OK`) without duplicating ledger entries or downstream fan-out. Financial records are split into strictly append-only **`ledger_entries`** (every state transition and money movement) and a materialized **`transactions`** projection updated under row-level locks with monotonic state-rank guards so late/out-of-order webhooks never regress terminal states (`settled`, `reversed`) and partial refunds/disputes accumulate accurately.
4. **Multi-Tenant Defense in Depth (PostgreSQL RLS + Role Separation):** Every tenant-scoped table carries `tenant_id` and `environment` (`sandbox` | `live`), protected by Postgres Row-Level Security with `FORCE ROW LEVEL SECURITY` and strict DB role separation (`baas_migrator` table owner vs. `baas_app` with `NOBYPASSRLS`). Pre-auth lookups (`source_id`, `api_key_hash`) use narrow `SECURITY DEFINER` Postgres functions rather than bypassing RLS, and policies safely guard pooled sessions via `NULLIF(current_setting('app.tenant_id', true), '')::uuid` with PgBouncer/transaction-pooler simple-protocol support.
5. **DNS-Rebinding-Proof Signed Outbound Routing:** Outbound fan-out workers enforce SSRF protection inside Go's `net.Dialer.Control` hook—validating the actual connected IP after DNS resolution against loopback, RFC1918, IPv4-mapped IPv6, link-local, CGNAT (`100.64.0.0/10`), and cloud-metadata CIDRs while preserving TLS SNI and disabling HTTP redirects (`http.ErrUseLastResponse`). Every outbound delivery is signed with `X-Baas-Signature`, `X-Baas-Timestamp`, `X-Baas-Delivery-Id`, and `X-Baas-Idempotency-Key`.

---

## 5. System Architecture & Canonical Data Model

High-write append-only tables (`raw_events`, `delivery_attempts`) use time-ordered **UUIDv7** primary keys and partition-ready `(created_at, id)` keys to prevent B-tree index bloat and support clean Postgres time-partitioning at scale.

```mermaid
erDiagram
    TENANTS ||--o{ API_KEYS : has
    TENANTS ||--o{ SOURCES : configures
    TENANTS ||--o{ ROUTES : configures
    SOURCES ||--o{ RAW_EVENTS : receives
    RAW_EVENTS ||--o| CANONICAL_EVENTS : normalizes_to
    CANONICAL_EVENTS ||--o{ LEDGER_ENTRIES : appends
    LEDGER_ENTRIES }o--|| TRANSACTIONS : projects_into
    CANONICAL_EVENTS ||--o{ DELIVERY_ATTEMPTS : fans_out
    ROUTES ||--o{ DELIVERY_ATTEMPTS : targets
    DELIVERY_ATTEMPTS ||--o| DEAD_LETTER_EVENTS : escalates_to
```

| Table | Purpose | Key Invariants |
| :--- | :--- | :--- |
| `tenants` | Logical isolation boundary for multi-tenancy | Scoped across `sandbox` and `live` environments |
| `api_keys` | Programmatic auth credentials | Stored as salted hashes (`baas_live_...` / `baas_test_...`) with explicit scopes (`admin`, `read`, `ingest`, `replay`); verified lookups cached briefly in memory |
| `sources` | Inbound provider webhook configurations | Envelope-encrypted primary & secondary signing secrets (AES-256-GCM) for zero-downtime key rotation; cached in memory with TTL/invalidation on ingest hot path |
| `raw_events` | Immutable archive of verified inbound webhooks | Append-only (`INSERT`-only grants + trigger); UUIDv7 + partition-ready `(created_at, id)`; unique `(tenant_id, source_id, external_event_id)` |
| `canonical_events` | Vendor-neutral normalized financial events | Append-only; standardized `event_type` (e.g., `payment.succeeded`, `payout.settled`, `transfer.created`), `provider`, `occurred_at` |
| `ledger_entries` | Immutable financial movement & state-transition log | Strictly `INSERT`-only; records every `authorization`, `capture`, `settlement`, `refund`, `dispute`, `fee`, `payout`, or `transfer` with `amount_minor` (`BIGINT`) and ISO-4217 `currency` (`CHAR(3)`) |
| `transactions` | Materialized current-state projection per `external_object_id` | One row per `(tenant_id, environment, source_id, external_object_id)`; updated atomically under `SELECT ... FOR UPDATE` with monotonic state-rank guard plus `refunded_amount_minor` and `disputed_amount_minor` |
| `routes` | Downstream webhook fan-out destinations | Target URL, filter predicate, payload format (`canonical` \| `raw` \| `both`), rate limit, retry & circuit-breaker policy |
| `delivery_attempts` | Full delivery trace per `(canonical_event, route)` | UUIDv7 + partition-ready `(created_at, id)`; attempt number, HTTP status, latency, redacted response snippet |
| `dead_letter_events` | Exhausted or circuit-broken deliveries | Resolution status (`open`, `replayed`, `ignored`), replay count, replay audit trail |

---

## 6. Explicit Non-Goals for `v1.0.0`

To deliver a focused, rock-solid `v1.0.0`, the following are intentionally out of scope:

- **Not a full accounting/ERP suite:** Records an authoritative, immutable financial event/movement log and transaction state projection—not general-ledger charts of accounts, invoicing, or tax filing.
- **Not an outbound payment initiation SDK:** Inbound webhook & financial event hub only (does not wrap outbound payment creation APIs across providers).
- **Not a self-serve SaaS billing portal:** Tenant and API key management is handled via API, CLI, and dashboard; subscription billing for hosted `baas.to` is post-`v1.0.0`.
- **No Kafka or Kubernetes prerequisite:** A single Go binary + PostgreSQL 16+ (with River) keeps local dev and self-hosting trivial—with Valkey/Redis strictly optional for multi-node rate limiting and circuit breakers.
