# ADR-0007: Internal CA and separate mTLS listener for agents

Status: Accepted (2026-12-21)

## Context
Agents need a strong, revocable identity. The dashboard API usually sits behind a
TLS-terminating reverse proxy, which would strip client certificates.

## Decision
- The API server runs a dedicated agent CA (ECDSA P-256, `agent.pki_dir`, keys 0600).
- Enrollment: `POST /api/v1/agents/enroll` on the public API with a one-time
  token (hashed at rest, limited uses, expiry). The agent sends a CSR; the server
  signs only the public key and sets the identity itself (`urn:invoker:agent:<uuid>`
  SAN, clientAuth EKU). Default lifetime 30 days.
- After enrollment agents talk only to a separate listener (`agent.bind`, default
  :8443) that terminates TLS itself and requires a client certificate chaining to
  the agent CA. The listener's server certificate is issued by the same CA, and
  agents trust only that CA on this channel.
- Every request re-checks the certificate serial in `agent_certificates`
  (revocation is immediate, no CRL distribution needed) plus timestamp/nonce
  replay protection.
- Rotation: agents call `/agent/v1/certificate/renew` over mTLS before expiry.
- Admins can pin the CA during enrollment with the fingerprint shown when the
  enrollment token is created.

## Consequences
Port 8443 must be reachable from managed hosts and passed through (TCP) by any
load balancer. The CA key must be backed up with the database.
