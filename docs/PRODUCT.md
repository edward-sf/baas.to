# `baas.to` — Product Specification

> **`baas.to` — The Open-Source Financial Webhook Hub.**
> *BaaS to your stack: zero-drop webhook ingestion, canonical transaction normalization, immutable Postgres ledger recording, and reliable fan-out routing for embedded finance.*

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
- **Startups & solo founders** self-hosting on Supabase Postgres + Redis who want production-grade reliability without maintaining custom webhook plumbing.

---

## 3. Product Model (Open-Core Strategy)

`baas.to` is built **open-core** under the MIT license. The self-hostable engine is multi-tenant by design so the same core codebase can also power a hosted SaaS at `baas.to`.

| Layer | MIT Open-Source Core (`v1.0.0`) | Future Hosted Cloud / Commercial (`post-v1.0.0`) |
| :--- | :--- | :--- |
| **Ingestion & Queueing** | FastAPI edge API, Celery/Redis workers, zero-drop persistence, dual-secret rotation | Managed multi-region HA endpoints (`in.baas.to`), autoscaling burst capacity |
| **Provider Adapters** | **Stripe** (Payments, Connect, Treasury) + **Generic Custom HMAC** + open Python Adapter SDK | Managed enterprise connector pack (Unit, Increase, Column, Treasury Prime, Adyen, Plaid) |
| **Canonical Ledger** | Immutable `raw_events`, `canonical_events`, and `ledger_transactions` in Supabase Postgres with RLS | Cross-provider reconciliation jobs, Slack/PagerDuty anomaly alerts, S3/Parquet cold archival |
| **Routing & DLQ** | Filter-based fan-out, outbound HMAC signing, rate limiting, circuit breakers, DLQ + replay | Cross-region failover routing, programmable transformations |
| **Interfaces** | REST/OpenAPI 3.1 API, `baas` CLI, lightweight web dashboard | Team SSO/SAML, granular RBAC, SOC 2 / PCI-DSS audit export packs, usage-based billing |

---

## 4. Five Non-Negotiable Financial Guarantees

1. **Zero-Drop Ingestion:** Cryptographic signature verification and durable `raw_events` persistence (enforcing unique `(tenant_id, source_id, external_event_id)`) complete *before* returning `202 Accepted` and enqueuing Celery work. A reconciliation sweeper recovers any accepted event if Redis is momentarily unavailable.
2. **Exact Integer Money Arithmetic:** All monetary amounts are stored as `BIGINT` minor currency units (`amount_minor`, e.g., `1999` with `USD` = $19.99) alongside `CHAR(3)` ISO-4217 currency codes. Floating-point types are prohibited across the entire pipeline.
3. **Strict Idempotency & Out-of-Order Resilience:** Duplicate webhook deliveries return clean idempotent acknowledgments (`200 OK`) without duplicating ledger records or downstream fan-out. Out-of-order deliveries preserve provider `occurred_at` timestamps and never regress terminal transaction states (`settled`, `reversed`).
4. **Multi-Tenant Defense in Depth (Supabase RLS):** Every tenant-scoped table carries `tenant_id` and `environment` (`sandbox` | `live`), protected by Postgres Row-Level Security enforced per transaction via `SET LOCAL`, fully compatible with Supabase Supavisor/PgBouncer transaction pooling (`statement_cache_size=0`).
5. **SSRF-Safe Signed Outbound Routing:** Outbound fan-out workers validate resolved DNS IP addresses against loopback, RFC1918, link-local, and cloud-metadata CIDR blocks (defending against SSRF and DNS rebinding) and sign every delivery with `X-Baas-Signature`, `X-Baas-Timestamp`, `X-Baas-Delivery-Id`, and `X-Baas-Idempotency-Key`.

---

## 5. System Architecture & Canonical Data Model

```mermaid
erDiagram
    TENANTS ||--o{ API_KEYS : has
    TENANTS ||--o{ SOURCES : configures
    TENANTS ||--o{ ROUTES : configures
    SOURCES ||--o{ RAW_EVENTS : receives
    RAW_EVENTS ||--o| CANONICAL_EVENTS : normalizes_to
    CANONICAL_EVENTS ||--o{ LEDGER_TRANSACTIONS : records
    CANONICAL_EVENTS ||--o{ DELIVERY_ATTEMPTS : fans_out
    ROUTES ||--o{ DELIVERY_ATTEMPTS : targets
    DELIVERY_ATTEMPTS ||--o| DEAD_LETTER_EVENTS : escalates_to
```

| Table | Purpose | Key Invariants |
| :--- | :--- | :--- |
| `tenants` | Logical isolation boundary for multi-tenancy | Scoped across `sandbox` and `live` environments |
| `api_keys` | Programmatic auth credentials | Stored as salted hashes (`baas_live_...` / `baas_test_...`) with explicit scopes (`admin`, `read`, `ingest`, `replay`) |
| `sources` | Inbound provider webhook configurations | Envelope-encrypted primary & secondary signing secrets (AES-256-GCM) for zero-downtime key rotation |
| `raw_events` | Immutable archive of verified inbound webhooks | Append-only; unique `(tenant_id, source_id, external_event_id)`; stores raw headers, raw body, verification status |
| `canonical_events` | Vendor-neutral normalized financial events | Standardized `event_type` (e.g., `payment.succeeded`, `payout.settled`, `transfer.created`), `provider`, `occurred_at` |
| `ledger_transactions` | Authoritative financial transaction record | `amount_minor` (`BIGINT`), `currency` (`CHAR(3)`), `direction`, `status`, `external_object_id`, `idempotency_key` |
| `routes` | Downstream webhook fan-out destinations | Target URL, filter predicate, payload format (`canonical` \| `raw` \| `both`), rate limit, retry & circuit-breaker policy |
| `delivery_attempts` | Full delivery trace per `(canonical_event, route)` | Attempt number, HTTP status, latency, redacted response snippet, next retry timestamp |
| `dead_letter_events` | Exhausted or circuit-broken deliveries | Resolution status (`open`, `replayed`, `ignored`), replay count, replay audit trail |

---

## 6. Explicit Non-Goals for `v1.0.0`

To deliver a focused, rock-solid `v1.0.0`, the following are intentionally out of scope:

- **Not a full accounting/ERP suite:** Records an authoritative, immutable transaction event ledger—not double-entry chart-of-accounts bookkeeping, invoicing, or tax reporting.
- **Not an outbound payment initiation SDK:** Inbound webhook & financial event hub only (does not wrap outbound payment creation APIs across providers).
- **Not a self-serve SaaS billing portal:** Tenant and API key management is handled via API, CLI, and dashboard; subscription billing for hosted `baas.to` is post-`v1.0.0`.
- **No Kafka or Kubernetes prerequisite:** FastAPI + Celery/Redis + Supabase Postgres keeps local dev and self-hosting simple while scaling cleanly to thousands of webhooks/sec.
