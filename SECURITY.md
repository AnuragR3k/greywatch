# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| v0.2.0  | :white_check_mark: |
| < v0.2.0 | :x: Unsupported |

Only **v0.2.0** is supported at launch. Previous versions are unsupported and will not receive security updates.

## Private Disclosure Contact

Security vulnerabilities should be reported privately before any public disclosure.

**Contact:** `security@greywatch.example`

> **Note:** `security@greywatch.example` is a placeholder address. It must be replaced with a real, monitored address before Greywatch is publicly announced.

Preferred channels:
- Encrypted email to the contact address above (PGP)
- GitHub Private Vulnerability Advisory (GitHub Security Advisories)

Please do not open public issues or pull requests for security vulnerabilities.

## Scope

Greywatch is a **self-hosted single-operator SIEM**. It is not a hosted service, and there is no multi-tenant SaaS boundary.

### In scope
- Self-hosted single-operator deployment
- Caddy TLS at the edge (ingress termination)
- Loopback-bound backend (the API listens on loopback only; Caddy proxies to it)
- Authentication, authorization, rate limiting, audit chain, SQLite database integrity, backup and restore

### Out of scope
- Multi-tenant isolation (single-operator only)
- SSO / external identity providers
- Alert delivery (webhook and email alerting are not yet implemented)
- Hosted service / SaaS operation (Greywatch is self-hosted only)

## Response Expectations

- Reports are acknowledged within **5 business days**.
- You will receive an initial assessment and an expected timeline for remediation or a documented limitation.
- Public disclosure timing is coordinated with the reporter; we ask that you refrain from public disclosure until we have had a reasonable opportunity to respond and, where applicable, ship a fix.

## Preferred Format

- **Encrypted email** to `security@greywatch.example` (include a PGP public key if you would like an encrypted reply), or
- **GitHub Private Vulnerability Advisory** (recommended for GitHub-hosted reports)

Include as much of the following as possible: affected version(s), component(s), steps to reproduce, impact, and any mitigations you are aware of.
