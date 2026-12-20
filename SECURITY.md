# Security Policy

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting
("Security" tab → "Report a vulnerability") on this repository. Include steps to
reproduce, affected version or commit and impact. You will receive an
acknowledgement within 5 working days.

## Supported versions

Only the latest release and the `develop` branch receive security fixes until 1.0.

## Security design summary

- Passwords: Argon2id (m=19 MiB, t=2, p=1), NIST-style length policy, common-password blocklist.
- Sessions: random 256-bit tokens, SHA-256 stored, `HttpOnly; SameSite=Strict; Secure` cookies,
  idle and absolute expiry, CSRF token required on state-changing requests.
- API tokens: scoped to a subset of the owner's permissions, expire (max 365 days), hashed at rest.
- Authorization enforced in the API on every route; users cannot grant permissions they lack.
- Login rate limiting per username+IP and per IP; generic error messages; constant work for unknown users.
- Append-only audit log (database trigger blocks updates).
- Strict Content-Security-Policy (no inline script), `X-Frame-Options: DENY`, `no-store` on API responses.
- The agent (Sprint 2+) will only execute typed, signed operations. There is no remote shell.

See [docs/security/threat-model.md](docs/security/threat-model.md).
