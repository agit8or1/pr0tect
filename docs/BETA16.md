# Managed CVE checks · beta.16

## Choose a mitigation

Open **Managed templates** on the dashboard or **Threat Intelligence → Managed Rules**. Select your HTTPS service and search for a product, CVE or path. Review the source, affected versions, legitimate uses and each path. **Test and propose** validates the group. Check its state in **Approval Queue** before enabling monitoring. New AI suggestions and manual CVE checks require human review.

There are seven signed templates in this build. Five refer to distinct CVEs. Two address generic exposure of private files. None adds to the OWASP attack signature count. A template can be available while the service has no matching policy. A block on a path is only a partial mitigation. Install the vendor fix and review prior access.

| New signed template | Intended scope and limits | Vendor guidance |
|---|---|---|
| Confluence restore | Three setup restore operations at the site root. Review legitimate recovery procedures before restricting them. | [Atlassian CVE-2023-22518](https://confluence.atlassian.com/security/cve-2023-22518-improper-authorization-vulnerability-in-confluence-data-center-and-server-1311473907.html) |
| Grafana snapshot | Three literal snapshot paths. A colon in a key name is literal. Ordinary keys stay available. | [Grafana CVE-2021-39226](https://github.com/grafana/grafana/security/advisories/GHSA-69j6-29vr-p3j9) |
| Nextcloud calendar proxy | Two delegation paths for all users. The signed user placeholder consumes exactly one nonempty segment. Legitimate calendar delegation is affected. | [Nextcloud CVE-2026-45281](https://github.com/nextcloud/security-advisories/security/advisories/GHSA-hrrv-mp25-26vv) |

These rules assume root-mounted applications. A reverse proxy that rewrites paths, aliases, alternate origins and non-HTTP transports can change coverage. Verify the actual external paths, keep the backend private, and test legitimate application activity. The proxy evaluates the decoded request path without its query. It does not verify the installed application patch level from HTTP traffic.

## Create a service-specific group

1. In **CVE Database**, search for the advisory and select **Build check**. A matching signed mitigation appears when available.
2. Confirm the service and method. For a custom check, enter one to eight exact paths on separate lines. No expressions, placeholders, queries or wildcards are accepted. Record the defensive reference and business impact.
3. Submit the check. All paths share a service binding, method, test report, approval state, observation counters and rollback. Use separate checks for different methods or approval schedules.
4. Review all paths in **Approval Queue**. Monitor first and review unexpected matches. Independent validation, a clean observation period, sample requirements, a healthy origin and the policy window still apply. A worker configuration change can require retiring a stale proposal and testing it again.
5. **Roll back to monitor** removes blocking for the whole group. **Retire** removes evaluation. Verify restored application behavior. Preserve evidence for any investigation.

## Upgrade and trust

Follow [the application upgrade instructions](UPDATE_CHANNELS.md). Back up the entire VM first. The existing signed base file and trust key remain intact. The additional group pack uses a separate pinned Ed25519 development key. Its private key is absent from the repository. The application distribution still uses GitHub and package hashes unless independent release review is configured. The embedded keys alone cannot protect against a replaced application.

The existing intelligence state format gains an optional list of additional routes and records the current pack version. No SQL migration is required. Existing single-path rules stay in place. Older proposals without matching inventory and policy fingerprints need fresh tests before promotion. Older builds cannot enforce all routes in a group. Retire grouped checks before a code downgrade and restore the matching pre-upgrade snapshot when rolling back the VM.

## Acceptance record

The isolated gateway ran ModSecurity 3.0.12 with the Ubuntu 3.3.5-2 package and signed CRS 4.31.0. Candidate checks rebuild an isolated engine from the configured pool's files, policy and inventory hashes. The isolated engine enforces test denials even if the service is monitoring. Live checks use the constrained gateway matcher. They do not install executable AI output or modify the running worker policy.

- The new Confluence, Grafana and Nextcloud templates passed 12, 15 and 11 controls respectively on both packages. The isolated feed snapshot contained all five mapped CVEs, four also in KEV. These figures describe the release tests only.
- Local HTTPS tests recorded origin receipts for normal and retired paths and confirmed no receipt for blocked paths. Tests covered cross-rule conflicts, restart persistence, wrong signing keys, altered paths and worker replacement.
- Chromium exercised the dashboard count, template search, grouped proposal review, signed upgrade from 227 to 292 default inbound attack signatures and ruleset rollback. Desktop document dimensions matched all four requested viewports.
- Reproduce with the [signed browser test](BETA14.md) and the intelligence backend tests. Use an isolated storage directory and authorized private test origins.

Remaining checks include native application interoperability, tenant-specific policy tuning, independent release trust, real Windows RD Gateway testing and HA failover. No claim of total CVE coverage or production readiness is made.

On 16 December 2026 the Python regression suite ran 533 tests. 524 passed and nine skipped for optional native, hosted, container and provisioning environments. The disposable installation, managed settings browser check, signed release browser check and separate CVE lookup to grouped approval browser check passed. No live systemd service or firewall was modified.
