# How progress is measured

[Overview](../README.md) · [Roadmap](../ROADMAP.md) · [Source inventory](roadmap.json) · [Generated figures](dev-status.json)

The three percentages describe the **first web pilot**. All pilot items count equally. Future items appear separately and have no effect on the pilot. Documentation, branding and the reporting scripts do not count as implemented gateway features.

## Credit per item

Record a reproducible reference in the corresponding evidence field for every nonzero grade, passed check or blocker. Use commit links, test reports or redacted lab records that a reviewer can check.

| Measure | Credit |
| --- | --- |
| Development | 0 for planned work, 25 for an initial working part, 50 for partial behavior, 75 for substantially built and 100 for the full implementation |
| Testing and validation | 50 for passing automated CI coverage and 50 for a recorded lab run on the target configuration |
| Production readiness | 100 only for a complete implementation with both checks, documented production use and no unresolved blocker. Otherwise 0. |

For each measure, add the item scores, divide by the number of items and round down. Compute the total from individual items to avoid overweighting small phases. A phase still needs its exit review. A percentage alone cannot authorize deployment.

For example, an implemented rule rollback with automated tests and no lab run earns 100 for development, 50 for testing and 0 for readiness. A lab run raises testing to 100. Production evidence is still required for readiness.

## Updating the numbers

Edit [roadmap.json](roadmap.json) and its review date in the change that supplies the evidence. Keep item IDs stable, explain any scope change in the [changelog](../CHANGELOG.md) and clear obsolete evidence when behavior regresses.

From the repository root using Python 3.10 or later, run

```sh
python3 scripts/dev_status.py
python3 scripts/dev_status.py --check
```

The script generates the roadmap, both chart themes, the JSON summary and the marked README table. The check detects stale output and missing evidence fields. A reviewer must still assess the quality of the evidence.
