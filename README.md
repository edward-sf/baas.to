# BaaS.to

**The Open-Source Financial Webhook Hub.**

*BaaS to your stack: zero-drop webhook ingestion, canonical transaction normalization, immutable Postgres ledger recording, and reliable fan-out routing for embedded finance.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why `baas.to`?

Teams building on payment gateways and Banking-as-a-Service (BaaS) platforms keep rebuilding the same fragile, high-stakes webhook plumbing:

- **Traffic spikes drop money events** — card-swipe bursts, settlement batches, and provider retry storms overwhelm app APIs.
- **Generic webhook proxies don't speak finance** — they forward opaque JSON blobs without idempotent transaction state transitions, exact integer minor-unit currency handling, or out-of-order reconciliation.
- **Provider schemas fragment downstream code** — even within Stripe (Payments vs. Connect vs. Treasury), payload shapes diverge, and adding a second BaaS provider forces every internal service to learn a new dialect.
- **Incident recovery is risky** — replaying failed events safely without double-crediting accounts requires an immutable raw + canonical audit log and a structured Dead-Letter Queue (DLQ).

`baas.to` solves this as a dedicated, MIT-licensed, multi-tenant **Financial Webhook Control Plane** you can self-host today—or run as a hosted service at `baas.to`.

---

## Architecture

```mermaid
flowchart LR
    subgraph Providers["External Providers"]
        Stripe["Stripe (Payments / Connect / Treasury)"]
        Custom["Custom HMAC / BaaS Providers"]
    end

    subgraph Edge["Ingestion Layer (FastAPI)"]
        Ingest["POST /v1/ingest/{source_id}"]
        Verify["Signature Verify & Replay Guard"]
        Dedup["Idempotency & Raw Event Write"]
    end

    subgraph Queue["Async Processing (Redis + Celery)"]
        NormQ["Normalization Workers"]
        RouteQ["Fan-Out Delivery Workers"]
        DLQ["Dead-Letter Queue & Replay"]
    end

    subgraph Store["Supabase Postgres (RLS Multi-Tenant)"]
        RawDB[("raw_events (append-only)")]
        CanonDB[("canonical_events & ledger_transactions")]
        DelivDB[("routes & delivery_attempts")]
    end

    subgraph Consumers["Downstream Services"]
        App["Core App / Ledger API"]
        Risk["Fraud / Compliance / Analytics"]
    end

    Stripe --> Ingest
    Custom --> Ingest
    Ingest --> Verify --> Dedup
    Dedup --> RawDB
    Dedup --> NormQ
    NormQ --> CanonDB
    NormQ --> RouteQ
    RouteQ --> DelivDB
    RouteQ --> App
    RouteQ --> Risk
    RouteQ -.->|"Max retries / Circuit open"| DLQ
    DLQ -.->|"Manual or Bulk Replay"| RouteQ
```

---

## Core Capabilities (`v1.0.0` Scope)

- **Zero-Drop Edge Ingestion:** FastAPI ingestion with timing-safe cryptographic verification, dual-secret rotation, atomic deduplication, and durable `raw_events` persistence before async dispatch.
- **Pluggable Provider Adapters:** Out-of-the-box **Stripe** (Payments, Connect, Treasury) and **Generic Custom HMAC** (declarative JSONPath mapping) adapters, plus a clean Python `ProviderAdapter` protocol for extending to Unit, Increase, Column, Adyen, or Plaid.
- **Canonical Financial Model & Immutable Ledger:** Exact integer minor-unit arithmetic (`BIGINT` + ISO-4217 `CHAR(3)`), append-only raw/canonical audit tables, out-of-order state guards, and Supabase Postgres Row-Level Security (RLS).
- **Resilient Fan-Out Routing & DLQ:** Declarative event filters, SSRF-safe signed outbound deliveries (`X-Baas-Signature`), Redis per-route rate limits, exponential backoff with jitter, circuit breakers, and selective/bulk DLQ replay with dry-run previews.
- **Developer CLI & Lightweight Dashboard:** `baas` CLI (`simulate`, `routes apply`, `dlq replay`, `events tail`) plus an optional web UI for event inspection, raw-vs-canonical diffs, and DLQ operations.

---

## Tech Stack

- **API & Workers:** Python 3.12+, FastAPI, Celery, Redis, Pydantic v2, `httpx`, `structlog`
- **Database:** Supabase Postgres (SQLAlchemy 2.0 async, Alembic, Row-Level Security, PgBouncer/Supavisor-compatible)
- **CLI:** Typer + Rich
- **Lightweight Dashboard:** Next.js / React + Tailwind CSS (optional, API-driven)

---

## Documentation

- [**Product Specification (`docs/PRODUCT.md`)**](docs/PRODUCT.md) — Product vision, open-core strategy, financial guarantees, canonical data model, and explicit non-goals.
- [**Roadmap to `v1.0.0` (`docs/ROADMAP.md`)**](docs/ROADMAP.md) — Milestone breakdown (`v0.1.0` → `v1.0.0`) mapped to GitHub Issues and Sub-Issues.
- [**Contributing & DevOps Conventions (`CONTRIBUTING.md`)**](CONTRIBUTING.md) — Branch naming, Conventional Commits, PR workflow, and branch protection rules.
- [**Security Policy (`SECURITY.md`)**](SECURITY.md) — Responsible disclosure and financial webhook security model.

---

## License

MIT License — see [LICENSE](LICENSE).
