# Passive honeypot and evidence

[Feature plan](../FEATURES.md) · [Pilot criteria](../ROADMAP.md#p6) · [Architecture](ARCHITECTURE.md)

The opt-in lab sensor listens on a separate loopback HTTPS port. It has no upstream, login page, command interpreter or active response. It returns an empty 404 for a valid request and a bounded error for malformed input. It never forwards traffic to the protected application. A hit is a lead for review. It may be a health check, mistake or test.

## Local evidence

| Record | Scope |
| --- | --- |
| Observation | Random event ID, UTC capture time, profile revision, recognized method, path category, body length, response status and count of earlier dropped observations |
| Source correlation | A keyed identifier for the connected peer that changes by UTC day, tenant and service. It does not reconstruct a client behind a proxy. |
| Excluded | Raw IPs, request paths, query strings, header values, cookies, credentials, request bodies and private keys |
| Retention | At most 500 observations per service. Entries older than seven days are removed on the next write or review. The temporary workspace disappears on shutdown. Exported copies have their own lifetime. |

Only an administrator of the scoped inventory can access the evidence functions. The lab assumes a trusted local OS account. It accepts up to eight simultaneous requests after TLS negotiation, with a three-second read timeout. TLS failures before an HTTP request and excess connections are outside the complete observation set. Gaps can remain, including drops after the final retained event.

The export manifest contains the tenant, service, operator, export time and retained records. SHA-256 covers the compact, sorted JSON manifest. A separate HMAC binds the manifest to the source workspace and service. The verifier rejects a modified bundle even if the checksum was recalculated. Verification requires the original workspace key. Individual tags protect record contents but cannot prove the absence of deleted events or protect against an attacker with the workspace key. Local export files are private and existing files cannot be overwritten.

## Optional reporting

Reporting is off by default. The separate administrative path creates a one-time preview of an operator-selected HTTPS destination and the exact JSON body. It contains only a schema identifier, total observations, counts by method and an incomplete-request count. An example for a single observation follows.

```json
{"incomplete":0,"methods":{"GET":1},"observations":1,"schema":"pr0tect-counts-v1"}
```

Approval expires after five minutes. It is tied to the operator, tenant, service, destination, retained event IDs and report content. A replacement preview supersedes the previous one. Cancellation prevents a pending send. A send consumes approval before the first network operation. No queue, automatic retry, redirects or background telemetry are enabled. A collector can see the sender's network address and delivery time. HTTPS certificate validation uses the system trust store. No hosted collector has been provisioned.

## Evidence and limits

The [automated checks](../scripts/test_honeypot.py) used an isolated HTTPS fixture and a simulated collector. They checked listener separation, redaction, retention, export permissions, integrity, service boundaries, consent, cancellation, changes after preview and refusal to follow redirects. No live report was transmitted. Real collector interoperability, sustained traffic and independent lab validation remain open.
