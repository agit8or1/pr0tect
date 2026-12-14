# Signed alert intake

pr0tect accepts a limited subset of [Agit8or Connect draft v1 section 9](https://github.com/agit8or1/agit8or-connect/blob/88c874e408955f0f77ae2b7b267a4b4e32f87ef8/docs/PROTOCOL.md). An administrator imports a captured webhook for one saved service. There is no public endpoint, remote ticket write or automatic action. Interactive pairing, discovery, token exchange and live connector testing remain open.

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
