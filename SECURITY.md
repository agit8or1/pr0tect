# Security policy

Follow the [AGIT0R engineering standards](docs/ENGINEERING.md) for all human and automated changes, audit evidence and remediation targets.

pr0tect includes a [loopback-only HTTPS lab](docs/GATEWAY.md) and [private inventory](docs/INVENTORY.md#operating-limits) for fictional data. Keep the local OS account, private keys, authenticator seeds and test endpoints isolated. The [beta update channel](docs/UPDATE_CHANNELS.md) is for private testing. There is no production-supported release. Nothing in this repository should be placed in a live traffic path.

## Reporting a concern

For a sensitive finding, check the repository's [Security tab](https://github.com/agit8or1/pr0tect/security) for a private reporting option. If one is unavailable, [contact the maintainer](https://mspreboot.com/contact) to arrange a private channel before sending details. Include only the project name and a request for secure contact in the initial message.

Keep customer names, logs, traffic captures, credentials, private keys and vulnerability details out of public issues. For a general documentation correction, use [GitHub Issues](https://github.com/agit8or1/pr0tect/issues).

## Review priorities

The [first pilot](docs/PILOT.md) includes the following security reviews.

- Verify tenant isolation for read and write operations, background work, model inputs, caches, exports and restored backups. Repeat the tests with live integrations before fleet deployment.
- Rotate and revoke signing keys, reject stale updates, exercise offline recovery and verify that restoration cannot reintroduce revoked trust.
- Test certificate renewal failure, upstream identity checks, emergency lockdown expiry and local recovery without the controller.
- Check logs, traces, evidence retention, support exports and model inputs for sensitive data. Use synthetic values and verify deletion after expiry.
- Treat feeds and model output as untrusted. Test rule resource limits, independent approval and service continuity with AI and every connector disabled.
- Verify the limits of historical analysis. Missing evidence must remain visible. Only an authorized investigator can confirm compromise or close a case.

[Architecture](docs/ARCHITECTURE.md) · [Pilot review](ROADMAP.md#p6) · [Overview](README.md)
