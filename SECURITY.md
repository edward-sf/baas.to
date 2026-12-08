# Security Policy

Because `baas.to` handles financial webhook payloads, signing secrets, and embedded finance transaction records, security is treated as a first-class invariant.

## Supported Versions

During pre-`v1.0.0` development, security fixes are applied directly to `main` and cut in the next minor/patch release. Once `v1.0.0` is released, security patches will be supported for the latest `v1.x` release line.

## Reporting a Vulnerability

**Please do not report security vulnerabilities via public GitHub Issues.**

Instead, please report them privately using **GitHub Private Vulnerability Reporting** (under the repository's **Security** tab -> **Report a vulnerability**) or by contacting the maintainer directly.

Please include:
- A clear description of the vulnerability and affected component(s).
- Steps to reproduce or a minimal proof-of-concept.
- Potential security impact (e.g., signature bypass, cross-tenant RLS leak, SSRF, secret disclosure).

You can expect an initial acknowledgment within **48 hours** and a remediation timeline once reproduced.

## Core Security Invariants in Scope

- **Cryptographic Verification:** Timing-safe signature validation (`hmac.compare_digest`) and replay-window enforcement on all inbound webhooks.
- **Tenant Isolation:** Postgres Row-Level Security (RLS) across all tenant-scoped tables.
- **Secret Protection:** Envelope encryption (AES-256-GCM) for stored inbound/outbound signing secrets and salted hashing for API keys.
- **Outbound SSRF Defense:** Resolved-IP filtering blocking loopback, RFC1918, link-local, and cloud-metadata CIDRs on all fan-out webhook routes.
- **PII Hygiene:** Redaction of sensitive fields in structured logs and payload previews.
