# How progress is measured

[Overview](../README.md) · [Roadmap](../ROADMAP.md) · [Source inventory](roadmap.json) · [Generated figures](dev-status.json)

The charts cover the **first web pilot**. Each pilot item has the same weight. Future tracks have their own figures and do not enter the total. Design documents, examples, artwork and reporting tools earn no gateway implementation credit.

## Evidence and scoring

Record a reproducible reference under the matching key in each item's `evidence` object. Use a commit, build report, review record or redacted test result. Record an open blocker under `blocked` with its own evidence.

| Measure | What earns credit |
| --- | --- |
| Development | Set `development` to 0 for planned work, 25 for an initial working part, 50 for partial behavior, 75 for substantially built or 100 for complete implementation. |
| Testing and validation | A passing automated check (`ci`) and a recorded run on the target configuration (`lab`) each earn 50 points. |
| Pilot readiness | Earn 100 only with full implementation, both checks, a documented review of the acceptance criterion (`pilotApproved`) and no open blocker. |
| Production use | Earn 100 only when pilot readiness still holds and a separate record demonstrates use of the reviewed version in production (`production`). |

An item can pass its lab run and still be awaiting review. A reviewed rollback feature with no field evidence scores **100 / 100 / 100 / 0**. If a blocker opens, it scores **100 / 100 / 0 / 0** until resolved. Remove obsolete approvals and evidence when behavior changes. A reviewer still needs to assess each reference.

Add individual scores for each measure, divide by the number of items and round down. The overall total uses individual items rather than phase averages. Percentages never authorize deployment. Each phase has a separate exit review.

## Updating the numbers

Edit [roadmap.json](roadmap.json) and its review date in the same change as the evidence. Keep IDs stable and document scope changes in the [changelog](../CHANGELOG.md). From the repository root, use Python 3.10 or later.

```sh
python3 scripts/dev_status.py
python3 scripts/dev_status.py --check
python3 -m unittest discover -s scripts
```

The generator updates the roadmap, both chart themes, the JSON summary and the marked README table. The check catches stale output and missing evidence. In [summary schema version 2](dev-status.json), pair the four entries in each `percentages` array with their matching `labels`. The third value now tracks pilot readiness. The fourth tracks documented production use.

## Packaging evidence

A December 13, 2026 Linux integration test used a verified source archive and local packages. It rejected a modified archive, prepared an isolated user environment and restarted the same build offline. An existing workspace was preserved. Verified public downloads, an upgrade and reversal on a supported VM remain outstanding.

## Latest validation record

On December 13, 2026, all 70 Python tests passed against the [monitor and evidence build](https://github.com/agit8or1/pr0tect/commit/8a6e0fa43b3b0e389d700188477eb8842268a6c0). The separate dashboard logic checks passed for eight replay actions, policy comparisons, history and the two reporting previews. These checks do not establish rendered browser compatibility.

The separate Linux packaging check verified the same runtime from a clean user directory, on repeat startup and on offline restart. On every run the dashboard reported six passing synthetic compatibility checks, eight monitor settings combinations and a disabled honeypot with no observations. The packaging fixture remains internal pending beta review.
