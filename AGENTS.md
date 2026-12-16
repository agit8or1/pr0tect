# pr0tect release policy

Publish every release, including betas, on `main`. Use development and feature branches for work in progress. A push only to a work branch does not publish a release.

Preserve history and unrelated changes. Include the new version, changelog, verified application inventory, pinned installer chain, upgrade guide and test results. Run the release checks in docs/UPDATE_CHANNELS.md before advancing main. Verify the public manifest and update discovery from the previous version after publication. Do not deploy to customer gateways as part of a GitHub release.
