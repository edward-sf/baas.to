# BaaS.to
An asynchronous, high-throughput webhook processing service designed to reliably route and record embedded finance transactions.

**Domains:** `Embedded Finance (BaaS)`

## Tech Stack

- **Python (FastAPI, Celery/Redis)**
- **Supabase Postgres**

## Architecture

Builds a resilient ingestion point for third-party payment gateways. It uses FastAPI's asynchronous capabilities paired with Celery for background task processing to ensure no webhooks are dropped during traffic spikes. Validated transactions are written securely to Supabase.
