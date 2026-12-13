# Security policy

pr0tect is in the design phase. There is no supported gateway version or security update channel. Nothing in this repository should be placed in a live traffic path.

## Reporting a concern

For a sensitive finding, check the repository's [Security tab](https://github.com/agit8or1/pr0tect/security) for a private reporting option. If one is unavailable, [contact the maintainer](https://mspreboot.com/contact) to arrange a private channel before sending details. Include only the project name and a request for secure contact in the initial message.

Keep customer names, logs, traffic captures, credentials, private keys and vulnerability details out of public issues. For a general documentation correction, use [GitHub Issues](https://github.com/agit8or1/pr0tect/issues).

## Review priorities

The first review should cover policy signing, recovery access, TLS handling, unsafe rule behavior, sensitive data in telemetry and any interaction between advisory content and model workers. Before fleet deployment, add independent checks for cross-customer access.

[Architecture](docs/ARCHITECTURE.md) · [Pilot review](ROADMAP.md#p6) · [Overview](README.md)
