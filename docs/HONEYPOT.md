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

The persistent inventory restricts evidence functions to an authenticated administrator. The disposable dashboard uses an isolated synthetic workspace. Local users with access to that dashboard can operate the lab sensor and export its simulated evidence. It has no reporting credentials or send endpoint. The lab assumes a trusted local OS account. It accepts up to eight simultaneous requests after TLS negotiation, with a three-second read timeout. TLS failures before an HTTP request and excess connections are outside the complete observation set. Gaps can remain, including drops after the final retained event.

The export manifest contains the tenant, service, operator, export time and retained records. SHA-256 covers the compact, sorted JSON manifest. A separate HMAC binds the manifest to the source workspace and service. The verifier rejects a modified bundle even if the checksum was recalculated. Verification requires the original workspace key. Individual tags protect record contents but cannot prove the absence of deleted events or protect against an attacker with the workspace key. Local export files are private and existing files cannot be overwritten.

## Optional reporting

Both destinations start **off**. They have independent one-time approvals and cancellations.

| Destination | Consent scope |
| --- | --- |
| Private collector | The administrator reviews the specific operator-selected HTTPS endpoint. |
| pr0tect community | The administrator reviews a separately configured shared HTTPS endpoint. No address is embedded. The channel stays unavailable until provisioned. |

The authenticated administrative path previews the destination and the exact JSON body. It contains only a schema identifier, total observations, counts by method and an incomplete-request count. An example for a single observation follows.

```json
{"incomplete":0,"methods":{"GET":1},"observations":1,"schema":"pr0tect-counts-v1"}
```

Approval expires after five minutes. It is tied to the operator, tenant, service, channel, destination, retained event IDs and report content. A replacement preview or cancellation affects only the selected channel. Private approval cannot be reused for community reporting, even when both channels have the same endpoint. A send consumes approval before the first network operation. No queue, automatic retry, redirects or background telemetry are enabled. A collector can see the sender's network address and delivery time. HTTPS certificate validation uses the system trust store. No hosted collector has been provisioned.

## Collector boundary

The optional [receiver](../pr0tect/collector.py) is a WSGI application with no automatically started listener. It accepts HTTPS submissions at a fixed path and checks body size, schema, expected field names, method labels and count consistency. The receiver stores only validated aggregate JSON, its digest and the UTC day. It keeps up to 10,000 pending samples, pruning older days upon receipt. Identical daily counts collapse into one entry, including coincidental duplicates. The counts cannot establish a unique contributor count or malicious activity.

All submissions stay untrusted and separate from policy decisions. There is no automatic blocking, rule publication or reputation feed. Collector authentication, public-facing rate controls, public deployment and operational review remain open. External infrastructure logs have separate retention and privacy considerations.

## Evidence and limits

The [automated checks](../scripts/test_honeypot.py) used an isolated HTTPS fixture and a simulated collector. They checked listener separation, redaction, retention, export permissions, integrity, service boundaries, consent, cancellation, changes after preview and refusal to follow redirects. They also verified that canceling or approving one destination leaves the other independent. The [collector tests](../scripts/test_collector.py) passed a synthetic report through a private loopback TLS connection with certificate validation and checked the exact stored fields. No external report was transmitted. Hosted interoperability, sustained traffic and independent lab validation remain open.

## Independent review of counts

The [local review desk](../pr0tect/corroboration.py) processes detached Ed25519 decisions separately from HTTP intake. The collector administrator pins each public key to an independent reviewer group. Two keys from the same group count once. The desk verifies the collector ID, UTC day, digest, decision and issuer. Identical daily samples collapse into one pending record. Repeated votes carry no extra weight. A signed dispute remains attached even if its signer later leaves the trusted set.

A sample needs at least ten observations and a strict majority signal. Two confirming groups and matching authenticated local observations are required for review. Gaps, stale observations, full buffers, divergent patterns or a dispute prevent a positive result. A reviewable sample never changes policy. The desk cannot establish independence if an operator assigns related reviewers to different groups.

On December 14, 2026 the [two-destination HTTPS exercise](../scripts/test_exchange.py) checked the exact outgoing bytes. Cancellation on the community channel preserved private approval. Each authorized destination received one aggregate. A separate site matched the counts after two independent confirmations. A subsequent signed dispute changed the result from reviewable to disputed. Synthetic loopback collectors were used throughout.
