# pr0tect release policy

Publish every release, including betas, on `main`. Use development and feature branches for work in progress. A push only to a work branch does not publish a release.

Preserve history and unrelated changes. Include the new version, changelog, verified application inventory, pinned installer chain, upgrade guide and test results. Run the release checks in docs/UPDATE_CHANNELS.md before advancing main. Verify the public manifest and update discovery from the previous version after publication. Do not deploy to customer gateways as part of a GitHub release.

## Required engineering standards

Read [AGIT0R engineering standards](docs/ENGINEERING.md) before changing this repository. They apply to all agents and workflows. Review product-specific risks, test changes, check dependencies and report actual evidence and gaps. The release policy above specifies where authorized releases go. It grants no deployment permission.

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.
