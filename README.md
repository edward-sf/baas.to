# Bronze

**The Open-Source Financial Webhook Hub — by [Living Metal](https://livingmetal.dev).**

*Zero-drop webhook ingestion, canonical transaction normalization, immutable Postgres ledger recording, and reliable fan-out routing for embedded finance—shipped as a single Go binary.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why `bronze`?

Teams building on payment gateways and Banking-as-a-Service (BaaS) platforms keep rebuilding the same fragile, high-stakes webhook plumbing:

- **Traffic spikes drop money events** — card-swipe bursts, settlement batches, and provider retry storms overwhelm application APIs.
- **Generic webhook proxies don't speak finance** — they forward opaque JSON blobs without idempotent transaction state transitions, exact integer minor-unit currency handling, or out-of-order reconciliation.
- **Provider schemas fragment downstream code** — even within Stripe (Payments vs. Connect vs. Treasury), payload shapes diverge, and adding a second BaaS provider forces every internal service to learn a new dialect.
- **Incident recovery is risky** — replaying failed events safely without double-crediting accounts requires an immutable raw + canonical audit log and a structured Dead-Letter Queue (DLQ).

**Bronze** solves this as a dedicated, MIT-licensed, multi-tenant **Financial Webhook Control Plane** you can self-host with Postgres alone—or run as a hosted service on [livingmetal.dev](https://livingmetal.dev).

---

## Architecture

```mermaid
flowchart LR
    subgraph Providers["External Providers"]
        Stripe["Stripe (Payments / Connect / Treasury)"]
        Custom["Custom HMAC / BaaS Providers"]
    end

    subgraph Binary["Single Go Binary (bronze)"]
        subgraph Edge["Ingestion API (chi + Huma)"]
            Ingest["POST /v1/ingest/{source_id}"]
            Verify["Signature Verify & Replay Guard"]
            Tx["Atomic Tx: raw_events + River Job"]
        end

        subgraph Workers["River Async Workers (Go + pgx/v5)"]
            NormW["Normalization Workers"]
            RouteW["SSRF-Safe Fan-Out Workers"]
            DLQ["Dead-Letter Queue & Replay"]
        end

        UI["Embedded Vite + React SPA (//go:embed)"]
        CLI["CLI (serve / worker / migrate / simulate)"]
    end

    subgraph Store["PostgreSQL 16+ (RLS Multi-Tenant)"]
        RawDB[("raw_event_dedup + raw_events (UUIDv7)")]
        RiverQ[("river.river_job (transactional outbox)")]
        CanonDB[("canonical_events + ledger_entries + transactions")]
        DelivDB[("routes + delivery_attempts + dlq")]
    end

    subgraph Optional["Optional (Multi-Node Scale)"]
        Cache["Valkey / Redis (Distributed Rate Limits & Circuit Breakers)"]
    end

    subgraph Consumers["Downstream Services"]
        App["Core App / Ledger API"]
        Risk["Fraud / Compliance / Analytics"]
    end

    Stripe --> Ingest
    Custom --> Ingest
    Ingest --> Verify --> Tx
    Tx --> RawDB
    Tx --> RiverQ
    RiverQ --> NormW
    NormW --> CanonDB
    NormW --> RiverQ
    RiverQ --> RouteW
    RouteW --> DelivDB
    RouteW -.-> Cache
    RouteW --> App
    RouteW --> Risk
    RouteW -.->|"Max retries / Circuit open"| DLQ
    DLQ -.->|"Manual or Bulk Replay"| RiverQ
    UI --> Edge
    CLI --> Edge
```

---

## Core Capabilities (`v1.0.0` Scope)

- **Zero-Drop Transactional Ingestion:** Plain `chi` raw-body ingestion (`http.MaxBytesReader`) paired with `Huma` OpenAPI 3.1 management APIs, constant-time signature verification, dual-secret rotation, AES-256-GCM secret encryption, and atomic `raw_event_dedup` + `raw_events` + **River** job insertion in a single Postgres transaction—eliminating dual-write crash windows.
- **Pluggable Provider Adapters:** Out-of-the-box **Stripe** (Payments, Connect, Treasury) and **Generic Custom HMAC** (declarative JSONPath mapping) adapters behind a clean Go `ProviderAdapter` interface.
- **Canonical Financial Model & Immutable Ledger:** Exact integer minor-unit arithmetic (`BIGINT` + ISO-4217 `CHAR(3)`), split append-only **`ledger_entries`** + projected **`transactions`** state table, UUIDv7 + partition-ready event tables, and PostgreSQL Row-Level Security (RLS) with strict role separation.
- **Resilient Fan-Out Routing & DLQ:** Declarative event filters, `net.Dialer.Control` DNS-rebinding-proof SSRF protection, signed outbound deliveries (`X-Bronze-Signature`), per-route rate limits (in-memory or optional Valkey/Redis), exponential backoff with jitter, circuit breakers, and selective/bulk DLQ replay with dry-run previews.
- **Single-Binary CLI & Embedded Dashboard:** One `bronze` binary runs `bronze serve`, `bronze worker`, `bronze migrate`, `bronze simulate`, `bronze routes apply`, and `bronze dlq replay`, plus an optionally embedded Vite + React + TypeScript observability UI (`//go:build embed_ui`) with zero Node.js runtime in production.

---

## Tech Stack

- **Core Engine & CLI:** Go 1.24+, `chi`, `Huma` (OpenAPI 3.1), `pgx/v5`, `sqlc`, `goose`, `cobra`, `log/slog`, OpenTelemetry
- **Transactional Queue & Workers:** **River** (`riverqueue/river`, Postgres `SKIP LOCKED`) + optional Valkey / Redis (RESP-compatible) for multi-node distributed rate limits & circuit breakers
- **Database:** Provider-agnostic **PostgreSQL 16+** (role-separated RLS, PgBouncer/transaction-pooler compatible, UUIDv7 + partition-ready event tables)
- **Lightweight Dashboard:** Vite + React + TypeScript + Tailwind CSS (OpenAPI-typed client, embedded via `//go:embed`)

---

## Documentation

- [**Product Specification (`docs/PRODUCT.md`)**](docs/PRODUCT.md) — Product vision, open-core strategy, financial guarantees, canonical data model, and explicit non-goals.
- [**Roadmap to `v1.0.0` (`docs/ROADMAP.md`)**](docs/ROADMAP.md) — Six vertical phases (`v0.1.0` → `v1.0.0`) mapped to GitHub Issues and Sub-Issues.
- [**ADR-0001: Go, `pgx/v5`, River & Embedded SPA (`docs/adr/0001-go-pgx-river-stack.md`)**](docs/adr/0001-go-pgx-river-stack.md) — Rationale behind our stack choices and peer analysis (Svix, Convoy, Formance, Blnk, Lago).
- [**Contributing & DevOps Conventions (`CONTRIBUTING.md`)**](CONTRIBUTING.md) — Branch naming, Conventional Commits, PR workflow, and branch protection rules.
- [**AI Agent Engineering Guide (`AGENTS.md`)**](AGENTS.md) — Canonical architecture, financial/security invariants, and workflow rules for coding agents (also imported by `CLAUDE.md` and `.github/copilot-instructions.md`).
- [**Security Policy (`SECURITY.md`)**](SECURITY.md) — Responsible disclosure and financial webhook security model.

---

## License

MIT License — see [LICENSE](LICENSE).
