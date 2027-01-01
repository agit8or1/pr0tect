# pr0tect release policy

Publish every release, including betas, on `main`. Use development and feature branches for work in progress. A push only to a work branch does not publish a release.

Preserve history and unrelated changes. Include the new version, changelog, verified application inventory, pinned installer chain, upgrade guide and test results. Run the release checks in docs/UPDATE_CHANNELS.md before advancing main. Verify the public manifest and update discovery from the previous version after publication. Do not deploy to customer gateways as part of a GitHub release.

## Required engineering standards

Read [AGIT0R engineering standards](docs/ENGINEERING.md) before changing this repository. They apply to all agents and workflows. Review product-specific risks, test changes, check dependencies and report actual evidence and gaps. The release policy above specifies where authorized releases go. It grants no deployment permission.

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.

## Mandatory GitHub synchronization (appliance development)

- GitHub is the source of truth for pr0tect only. At the end of each verified development increment, commit and push the exact tested changes to the authorized development branch; confirm the remote commit and relevant CI results. Do not leave finished work only in a local workspace.
- Update the machine-readable [appliance progress tracker](os/development-progress.json), generated [task list](os/DEVELOPMENT.md), README summary, affected roadmap/evidence and build notes in the same increment or promptly after actual CI evidence arrives. Run `python3 os/progress.py --write` and `--check`; never mark unknown, failed or externally blocked work as verified.
- For every new verified development ISO, publish immutable versioned artifacts and SHA256SUMS through the authorized development publication path, verify independent readback, update [the download index](os/downloads/README.md), and confirm the link works. If permanent release creation fails, provide the latest qualified authenticated artifact and clearly distinguish the last permanent release. Do not label an older image as current or an unsigned development ISO as RC1/stable.
- Always check the actual default-branch landing page after a release or progress update. Maintain the README-only public-page change linking to the continuously updated development index and tracker, and pursue the required checks and independent review. Do not merge or change main, relax a security gate, self-approve findings, deploy, or change release trust without the applicable authorization and successful checks. Report the specific blocker if public-page publication cannot proceed. The owner authorizes unsigned development prereleases, not unsigned runtime updates or stable/RC promotion.
- Preserve other projects, existing installations, and historical evidence. No external integration is required for standard standalone installation, runtime or tests.
