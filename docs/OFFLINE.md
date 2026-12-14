# Signed advisory updates and recalls

[Advisory review](ADVISORIES.md) · [Rule trials](TRIAL.md) · [Verification tests](../scripts/test_offline.py)

An administrator can bring a KEV, OSV or EPSS snapshot to a disconnected site, verify who signed it and inspect its contents before acceptance. The same signed update and recall files can travel to multiple sites. Each site makes its own decision. The importer uses local files and requires no account with a cloud service. It never installs a rule, shares traffic or turns on reporting.

## Trust and review

| Operation | Authority and evidence |
| --- | --- |
| `feed-authority` | An administrator supplies a public root key obtained independently of the update, plus a root-signed delegation for one source and adapter. The key stays pinned in that workspace. |
| `feed-preview` | Verify the delegation, issuer signature, exact file and adapter checks. Return the terms, record count, current revision, proposed sequence, expiry, two digests and an approval value. Leave the database unchanged. |
| `feed-import` | An administrator provides the approval value. Repeat the checks and compare with the reviewed inputs under the writer lock. Commit the revision, status and authenticated receipt together. |
| `feed-status` | Show the issuer, key epoch, update and recall sequences, validity dates, digests and local state. Viewers can inspect this information. |
| `feed-recall` | An administrator applies a signed, cumulative list from the pinned root. The root can withdraw a snapshot even after the delegated key expires. |

Use a separate source name for a new signed channel. An existing manual source keeps its original provenance. Manual and hourly unsigned reads cannot replace a pinned channel. The issuer can be a local curator. The signature authenticates that curator's copy and carries its terms. It conveys no redistribution rights or assurance about the accuracy of a vendor claim.

The [producer helpers](../pr0tect/offline.py) use Ed25519 with separate signing purposes for delegations, manifests and recalls. The packet contains only `data` and `signature`. Each signature covers the purpose, a colon and the hexadecimal SHA-256 of the canonical JSON data. Keys and signatures are lowercase hexadecimal. The signed file hash covers every byte of the original snapshot. The recall ID covers the adapter and normalized records, so reformatting a JSON document or signing the same records again cannot undo a recall.

- An authority lasts up to 366 days. Rotation requires a higher epoch, retention of all revocations and explicit revocation of the outgoing issuer when it changes. A new epoch requires a fresh update. There is no automatic root replacement.
- A manifest lasts up to seven days within the delegation. Sequences must increase across rotations. An unchanged file can receive a newer signed receipt without duplicating the stored revision. The local clock must be reliable.
- Each packet is limited to 128 KiB and each snapshot to 16 MiB. A list holds up to 1,024 unique entries. Recall sequences must increase and retain every prior withdrawal. The identifiers apply across source names in the same tenant and adapter. A materially different snapshot has its own identifier.
- Local trust, receipts and recalls depend on the integrity of the workspace. A complete rollback of the workspace can also roll back the recall list. After restoring an older copy, reconcile it with the current root-signed notices before considering any trial.

## What operators see

**Threat intel → Offline updates** shows the issuer, signature status, validity window, digests and recall sequence. The local dashboard uses fixed fictional updates. A confirmation requires a session and a one-use review ticket valid for 90 seconds. An exported dashboard shows the captured status and cannot apply changes.

Live catalogs omit recalled records and preserve the old revision in history. Expired or rotated feeds are flagged. An expired signed EPSS source can no longer supply a fresh likelihood score. A customer report flags incomplete vendor evidence for review. An earlier captured review still describes the evidence available at capture.

A rule trial depends on the exact signed advisory inputs reviewed for it. If a required input expires, changes epoch or sequence, or is recalled, the gateway suspends the trial at its next check. Traffic then follows the remaining policy and any independent emergency restrictions. A replacement requires a new review. EPSS is informational.

## Lab verification

On December 14, 2026, two independent workspaces ran loopback HTTPS gateways with the same signed fictional OSV snapshot. Both had separately approved trials for the same test route. The table records the response to the same synthetic POST at each step.

| Event | Site A | Site B |
| --- | --- | --- |
| Both trials active | 403 blocked | 403 blocked |
| Only A has received the recall | 200 baseline | 403 blocked |
| B imports the same signed notice | 200 baseline | 200 baseline |
| Reopen both trial controllers | Old rule rejected | Old rule rejected |

A separate clock test kept a site disconnected and advanced past a five-minute feed expiry with time remaining on the trial. Its next request followed the baseline policy. Additional checks covered key rotation, replay, stale scores, viewer restrictions, interrupted writes, receipt changes and refusal of reformatted copies after reopening a workspace. The desktop and phone review exercised cancellation, import, recall and customer warnings.

## Optional HTTPS recall checks

After pinning a source, an administrator can run a single check. Substitute an approved HTTPS publisher and a real source name.

```sh
python -m pr0tect --as atlas/operator feed-sync vendor --url https://publisher.example/recalls.json
```

Add `--watch` for a foreground check every five minutes. The command runs separately from the interactive session. On transport failure or rejection it retries after 30 seconds and doubles the delay to a maximum of five minutes. Each attempt has a ten-second deadline. A one-time check exits with a nonzero code when attention is required.

The client sends a GET without credentials or workspace identifiers. The remote host can observe the address, time and file path. Use a shared file path without private identifiers. Redirects, compressed responses, credentials and query parameters are refused. Only a cumulative root-signed notice can withdraw data. A repeated identical list is harmless. A valid list at least 24 hours old still withdraws content but carries a freshness warning. Status indicates the last check, not whether a worker is running.

The [loopback test](../scripts/test_recall_sync.py) stopped the publisher while a trial was active. During the outage the route still returned 403. When the publisher came back with a signed withdrawal, the next check suspended the trial and the route returned 200. The request contained no customer, service, source or content identifier.

Disconnected sites still require manual delivery or a running watcher after reconnection. Expiry bounds the remaining trial lifetime. Hosted distribution, protection against full workspace rollback and independent review remain open.
