# Signed alert intake

pr0tect accepts a limited subset of [Agit8or Connect draft v1 section 9](https://github.com/agit8or1/agit8or-connect/blob/88c874e408955f0f77ae2b7b267a4b4e32f87ef8/docs/PROTOCOL.md). An administrator imports a captured webhook for one saved service. There is no public endpoint, remote ticket write or automatic action. The separate SDK lab exercises pairing and token exchange in memory. Live connector testing remains open.

## Bind one sender

Use a dedicated test connection. Verify the sender installation, receiver installation, connection UUID, receiver grant ID and the sender's dedicated Ed25519 public key through an independent administrative channel. Never accept a key supplied in the event itself. Each binding is local to a workspace. Use distinct receiver IDs, connection IDs and keys at different sites.

Create a JSON configuration with these fields. Replace the illustrative IDs and placeholder before use. Include only the alert types the sender is authorized to publish.

```json
{
  "connection": "122a1377-6932-496f-93c6-02fde5909418",
  "sender": "57a654d3-0a32-439a-8562-172161ac756d",
  "receiver": "0ca3bfc3-7a9c-4caa-b6fe-40e406e47ad5",
  "grant": "org-1",
  "public_key": "<64 lowercase hexadecimal characters>",
  "events": ["alert.raised", "alert.updated", "alert.resolved"]
}
```

Start an administrator session with `python -m pr0tect --as atlas/operator session`. Run the following commands inside the session. Check the returned key thumbprint before importing anything. The last command permanently disables the binding.

```text
connect-bind portal binding.json
connect-receive 122a1377-6932-496f-93c6-02fde5909418 headers.json body.json
connect-status portal
connect-revoke 122a1377-6932-496f-93c6-02fde5909418
```

The headers file is a JSON object containing the five Agit8or signature headers and optionally Content-Type. Preserve the canonical body exactly, including the absence of a trailing newline. Header and binding files are limited to 4 KiB each and the body to 8 KiB. Signatures must be within 120 seconds of local time. Send a newly signed delivery for an older event. The occurrence time orders changes to each condition.

## Supported profile

- Use the SDK's direct event envelope with zero hops, origin equal to sender, a UUID correlation ID, empty causation ID and the event ID as idempotency key.
- Alert data contains only `alert_id` and `severity`. Use a lowercase identifier up to 63 characters and one of info, low, medium, high or critical. Use opaque references without customer names. The receiver grant uses the same identifier format.
- Each connection and alert ID has one condition. A raise opens or reopens it. Updates and recoveries require an open condition. Timestamps must strictly increase per condition, including across recovery. Equal-second changes require reconciliation. Recovery leaves the investigation decision to an operator.
- Identical signed retries return duplicate. Changing content under an accepted ID is refused. Invalid input does not consume an ID. Empty connection tests and peer revocations take an empty tenant and empty data object.
- Status returns up to 100 rows including retained revoked history. The receiver keeps up to 50,000 receipts per connection. Use a new connection and key after revocation or exhaustion. Full workspace restoration can rewind revocation and deduplication state. Reconcile with the peer before resuming imports.

The [acceptance tests](../scripts/test_connect.py) exercise the published webhook vector, a second workspace, disabled access, local and peer revocation, retries after reopening, signed ID conflicts and recovery. Only local SQLite records and audit metadata are written. Live Clientst0r and m0nitor interoperability has not been established.

## SDK pairing

The [adapter](../pr0tect/paired.py) consumes a trusted SDK responder object. A host must compare the displayed pairing codes independently, approve one tenant grant and pass the confirmed code to the adapter. Only events:publish is accepted. There must be no reverse scopes. The local tenant must match the administrator's current workspace. Only raised and resolved alerts are accepted under this SDK profile.

The adapter rechecks the grant, connection state, key, scope and kill switch on each delivery. A manually imported webhook cannot use a paired connection. Reopening the inventory requires a matching active SDK receiver and explicit resume. A changed key requires a new binding. Local revocation remains terminal. A disconnected SDK host cannot relay updates. The bridge has no background job or public listener.

On December 14 the [interoperability test](../scripts/connect_lab.py) paired two in-memory [reference installations](https://github.com/agit8or1/agit8or-connect/tree/88c874e408955f0f77ae2b7b267a4b4e32f87ef8/python) using a disposable invitation. The peers agreed on a comparison code. Scoped token issuance succeeded and a ticket-write token was refused. Signed raised and resolved events updated one condition. A duplicate had no effect. A wrong grant, changed body, extra event type and delivery after revocation were refused.

With that SDK checkout and its test dependencies available, run the following from the pr0tect checkout on Linux.

```sh
PYTHONPATH=.:../agit8or-connect/python python scripts/connect_lab.py
```

The SDK is optional. Normal CI runs the local grant checks with a test double. The in-memory exchange does not establish production endpoint connectivity or independent approval by two people.

## Customer 360 incident plans

These commands prepare local records only. Use an unused dedicated connection and independently verify the numeric organization ID in Clientst0r. The following example maps portal to organization 42. Run the first command to preview and the second only after reviewing the exact tenant, connection, service, grant and organization.

```text
customer-route portal CONNECTION_ID 42
customer-route portal CONNECTION_ID 42 --approve PREVIEW_DIGEST
customer-plan CONNECTION_ID
customer-plan CONNECTION_ID --after 100
```

The route is fixed for the connection. Revoke a mistaken mapping and start with a new connection. No existing conditions are backfilled. The plan returns up to 100 steps after the last sequence number. It derives one incident ID per customer, connection, service and alert reference. Additional raises update that incident. Recovery adds a note for review. A later recurrence reopens the same incident. Alert state, planned action and receipt commit together.

The [tests](../scripts/test_connect.py) replayed each event, interrupted a write, reopened the inventory and verified two independent conditions. The [Clientst0r receiver](https://github.com/agit8or1/clientst0r/blob/5be90f209641e02bff117cdb861cda30b09ca278/connect/events.py) can store incoming signed events. Storage alone cannot demonstrate ticket creation. Live Customer 360 mapping, ticket delivery and recovery reconciliation remain unverified. No external ticket or notification is created by these commands.

## Native PSA lab

On December 14 the [offline adapter](../scripts/adapters/clientst0r.py) delivered signed-event plans to the native [Clientst0r](https://github.com/agit8or1/clientst0r/tree/5be90f209641e02bff117cdb861cda30b09ca278) Organization, Ticket and TicketComment models in memory. The approved customer owned one ticket through two raises, an update, recovery and reopening. Another condition created a second ticket. The other customer had zero. Redelivery created no new rows. A failed receipt rolled the ticket back. Changing the ticket to client-visible blocked further writes.

The adapter only runs on disposable SQLite. The receipt, staff-only ticket and internal note commit together. Recovery leaves sign-off with the technician. The [exercise](../scripts/clientst0r_lab.py) uses empty tables for unrelated nullable links and suppresses application signals, SLA, site assignment and notifications. It verifies the Customer 360 organization relationship through the ORM. Browser rendering and live delivery remain untested.

Run in a disposable Python 3.12 environment with Django 5.2.9, asgiref 3.9.1, sqlparse 0.5.5 and the pinned Clientst0r checkout as a sibling.

```sh
PYTHONPATH=.:../client-ref python scripts/clientst0r_lab.py
```
