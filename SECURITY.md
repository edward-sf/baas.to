# Security Policy

Because **Bronze** handles financial webhook payloads, signing secrets, and embedded finance transaction records, security is treated as a first-class invariant.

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

- **Cryptographic Verification:** Constant-time signature validation (`crypto/subtle.ConstantTimeCompare`) and replay-window enforcement on all inbound webhooks.
- **Tenant Isolation:** Postgres Row-Level Security (`FORCE ROW LEVEL SECURITY`) with strict DB role separation (`bronze_migrator` vs. `bronze_app` with `NOBYPASSRLS`) and narrow `SECURITY DEFINER` bootstrap lookup functions.
- **Secret Protection:** Envelope encryption (AES-256-GCM) for stored inbound/outbound signing secrets and salted hashing for API keys.
- **Outbound SSRF Defense:** Socket-level IP validation inside Go's `net.Dialer.Control` (`tcp4`/`tcp6`, calling `addr.Unmap()`) blocking loopback, RFC1918, `IsUnspecified()` (`0.0.0.0`/`::`), IPv4-mapped IPv6, link-local, multicast, CGNAT (`100.64.0.0/10`), NAT64 (`64:ff9b::/96`), and cloud-metadata CIDRs after DNS resolution, with `http.Transport.Proxy = nil`, `io.LimitReader` response caps, and disabled HTTP redirects. (In hosted multi-tenant environments, this complements network-layer egress isolation.)
- **PII Hygiene:** Redaction of sensitive fields in structured `log/slog` output and payload previews, plus 100% synthetic test fixtures.
