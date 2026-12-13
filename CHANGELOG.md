# Changelog

This log tracks changes to the project. There are no gateway releases yet.

## Unreleased

- Added a [bounded gzip size check](docs/GATEWAY.md#scope-and-limits) to the monitor. Requests retain their original bytes. Events identify incomplete checks and transport limits.

- Added a [one-command Linux demo installer](docs/INSTALL.md) with application verification, a local gateway self-test and an offline restart command.

- Added a [browser dashboard](docs/GATEWAY.md#interactive-dashboard) with live loopback test traffic, request and rule details, search, light and dark themes, JSON reports and a standalone offline replay.

- Added [reviewed service baselines](docs/GATEWAY.md#review-an-application-baseline) and evidence checks for each replacement.

- Added optional [source, country, reputation and rate checks](docs/GATEWAY.md#source-and-rate-checks) to the monitor. The web-lab-2 digest covers eight rule IDs. Address and geographic inputs are fictional snapshots.

- Started P2 with a [monitor-only HTTPS gateway](docs/GATEWAY.md), pinned metadata rules, two API policies, bounded HTTP/1.1 forwarding and an end-to-end rehearsal. No production or web server compatibility claims.

- Completed the P1 implementation with the [private certificate lab](docs/TLS_LAB.md), live context rotation, automatic renewal and failure alerts. Independent lab acceptance and release approval are still open.

- Added named operators, authenticator codes for administrators, read-only viewers, approved snapshot imports, revisioned monitor policies and authenticated review results. [Upgrade v1 workspaces](docs/INVENTORY.md#keep-an-inventory) before use. Operator identity now requires `--as TENANT/USER`.

- Added the [Linux inventory CLI](docs/INVENTORY.md), private per-tenant SQLite storage, revision checks, listener and build review, and a self-contained HTML report. The offline demo uses fictional services. No traffic handling or policy enforcement is enabled.
- Added [inventory tests](scripts/test_inventory.py) and recorded the first P1 evidence. Lab testing and release review are pending.

On December 13, 2026, the project published its initial design and pilot scope.

- Added [three interface mockups](docs/MOCKUPS.md) with fictional data to illustrate the proposed workflow.
- Defined the [web pilot and later protocol tracks](ROADMAP.md) with acceptance criteria.
- Documented [rule validation and recovery](docs/ARCHITECTURE.md), [service coverage](FEATURES.md) and [security reporting](SECURITY.md).
- Expanded the pilot from 44 to 60 items and later work from 29 to 33. Kept all existing IDs. Added IIS to the pilot and versioned application profiles to F7.
- Added [historical exposure analysis, policy simulation, coverage checks, emergency lockdown and incident review](FEATURES.md). Defined five optional AI roles.
- Moved tenant isolation, publisher key recovery and integration contract tests into the pilot. Added certificate automation, application baselines, drift monitoring and isolated backup verification.
- Published an [IIS walkthrough and proposed performance targets](docs/PILOT.md) and added [CrowdSec](COMPARISON.md#crowdsec) to the comparison.
- Added a [runnable offline example](docs/PILOT.md#run-the-offline-example) for historical matching and policy comparison on fictional events.
- Separated pilot approval from production use in the [progress reports](docs/DEVELOPMENT_STATUS.md). Summary schema version 2 has four values per row. No gateway implementation credit was added.

[Back to pr0tect](README.md)
