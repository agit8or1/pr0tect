# How progress is measured

[Overview](../README.md) · [Roadmap](../ROADMAP.md) · [Source inventory](roadmap.json) · [Generated figures](dev-status.json)

The **full project** includes every acceptance criterion in the roadmap. The cards at the top count all items once, including planned work. The two shaded rows show the web pilot and the additional product tracks separately. Indented rows identify blocked work, the honeypot, the sizing wizard and active work beyond the pilot. They contribute only through their parent track. Design documents, examples, artwork and reporting tools earn no gateway implementation credit.

## Evidence and scoring

Record a reproducible reference under the matching key in each item's `evidence` object. Use a commit, build report, review record or redacted test result. Record an open blocker under `blocked` with its own evidence.

| Measure | What earns credit |
| --- | --- |
| Development | Set `development` to 0 for planned work, 25 for an initial working part, 50 for partial behavior, 75 for substantially built or 100 for complete implementation. |
| Testing and validation | A passing automated check (`ci`) and a recorded run on the target configuration (`lab`) each earn 50 points. |
| Pilot readiness | Earn 100 only with full implementation, both checks, a documented review of the acceptance criterion (`pilotApproved`) and no open blocker. |
| Production use | Earn 100 only when pilot readiness still holds and a separate record demonstrates use of the reviewed version in production (`production`). |

An item can pass its lab run and still be awaiting review. A reviewed rollback feature with no field evidence scores **100 / 100 / 100 / 0**. If a blocker opens, it scores **100 / 100 / 0 / 0** until resolved. Remove obsolete approvals and evidence when behavior changes. A reviewer still needs to assess each reference.

For each scope, sum the individual scores, divide by the number of items in that scope and round down once. A track with ten criteria carries twice the weight of a track with five. Percentages never authorize deployment. Each phase has a separate exit review.

## Updating the numbers

Edit [roadmap.json](roadmap.json) and its review date in the same change as the evidence. Keep IDs stable and document scope changes in the [changelog](../CHANGELOG.md). From the repository root, use Python 3.10 or later.

```sh
python3 scripts/dev_status.py
python3 scripts/dev_status.py --check
python3 -m unittest discover -s scripts
```

The generator updates the roadmap, both chart themes, the JSON summary and the marked README table. The check catches stale output and missing evidence. In [summary schema version 2](dev-status.json), pair the four entries in each `percentages` array with their matching `labels`. The additive `project` and `expansion` fields cover the full project and work beyond the pilot. Existing `pilot`, `futureItems`, `phases` and `workerScaling` fields retain their scope. The `features` rows show selected details already counted in the totals.

## Packaging evidence

A December 13, 2026 Linux integration test used a verified source archive and local packages. It rejected a modified archive, prepared an isolated user environment and restarted the same build offline. An existing workspace was preserved. The [private VM check](OPERATIONS.md#build-review) later exercised upgrade and reversal. Public distribution remains pending.

## Latest validation record

The [Add service wizard](SERVICE_WIZARD.md#verification) adds P1-10. On December 14, 2026 the wizard passed the six workflow comparisons on each of IIS, Apache and Nginx. Browser tests exercised desktop and mobile setup, while the CLI test saved a local configuration without starting a persistent listener. External routing and production coverage remain unverified.

On December 14, 2026 the [application build](https://github.com/agit8or1/pr0tect/commit/eba0d4403997104763ee1684864139303c649c53) passed 230 local Python tests, the private upgrade and reversal cycle, and dashboard checks in two themes at widths of 390, 1024 and 1440 pixels. [Origin checks](https://github.com/agit8or1/pr0tect/actions/runs/49296276260) passed on Apache, Nginx and IIS. The [transport lab](TRANSPORT.md#verification) covers loopback peers only. [Connect](CONNECT.md) earns partial development credit for offline webhook handling. The container recipe is tested separately from the application files.

On December 14, 2026, the [two-site recall exercise](OFFLINE.md#lab-verification) verified F5-04 and F6-03. [Eleven automated tests](../scripts/test_offline.py) cover disconnected import, issuer changes, expiry, recovery from interrupted writes and suspension of dependent trials. The [application verification run](https://github.com/agit8or1/pr0tect/actions/runs/49280142608) covers the same files. Sites can now [retrieve signed notices](OFFLINE.md#optional-https-recall-checks) through an opt-in watcher or import a local file. The results add no pilot approval or production credit.

On December 14, 2026, the [customer workspace exercise](CUSTOMERS.md#lab-verification) verified F4-02 and F4-08 in two isolated workspaces. The [application verification run](https://github.com/agit8or1/pr0tect/actions/runs/49275067037) covers the same code. Both graphics now include these two criteria under MSP management. Multi-site delegation and live integrations remain open.

[Custom policy verification](CUSTOM_RULES.md#lab-verification) adds the rule editor and offline trace under P2-11 and JSON validation under P2-12. [Nine automated tests](../scripts/test_custom.py) exercise the evaluator, review controls and two-worker response path. The [verification run](https://github.com/agit8or1/pr0tect/actions/runs/49207433413) covers the application revision. Two additional [40-worker runs](CUSTOM_RULES.md#40-worker-verification) verified 203 HTTP/2 responses each on a shared host. Both items await pilot review. The dedicated capacity gate remains open.

[Emergency traffic controls](TRAFFIC.md#lab-verification) add P5-11 under the web pilot. [Nine automated tests](../scripts/test_traffic.py) cover the local operator and HTTPS paths, including scope, expiry, shared decisions and restart. The [verification run](https://github.com/agit8or1/pr0tect/actions/runs/49204239110) includes the application changes. No pilot or production approval has been granted.

The [certificate checks](TLS_LAB.md#external-renewal-and-rollback) cover F8-01 public inventory and F8-02 external replacement on the loopback HTTPS service. F8-03 stays open for protocol-specific deployment. The same build repeated the [40-worker exercise](WORKERS.md#recovery-exercise) on a shared host. Of 400 sessions, 390 stayed open, 10 reconnected and 1,190 replies had matching audit commits. The worker exit retained a possible evidence gap.

The [gateway acceptance exercise](GATEWAY.md#two-worker-acceptance) adds the eight remaining P2 lab results. P2-02 and P2-10 retain the separate server evidence below.

The [Linux inventory and certificate exercise](INVENTORY.md#linux-acceptance) covers the nine P1 criteria. The [40-worker recovery exercise](WORKERS.md#recovery-exercise) checked 400 open TLS sessions and retained recovery events. It used a shared host and earns no dedicated VM credit.

The [worker pool](WORKERS.md) has its own F5-05 row on both graphics. The row counts once under F5 in the full project and stays outside the pilot subtotal. Implementation is complete for the loopback monitor. Automated checks earn 50% validation. [Three synthetic series](WORKERS.md#shared-host-measurements) covered 1, 2, 4, 10 and 40 workers sharing six gateway CPUs. The target-hardware requirement still calls for a dedicated VM with at least 40 vCPUs.

On December 13, 2026 the [P2 compatibility run](https://github.com/agit8or1/pr0tect/actions/runs/49161575107) passed six direct and proxied web workflows on each of IIS 10.0, Apache 2.4.58 and Nginx 1.24.0. The [gateway report](GATEWAY.md#workflow-compatibility) identifies the host OS, exact scope and exclusions.

The [P3 review build](https://github.com/agit8or1/pr0tect/commit/b3dd4b2f17d98b106f8cff06592f4ea2ca6a8187) passed 97 Python tests in a clean local checkout and [on GitHub Actions](https://github.com/agit8or1/pr0tect/actions/runs/49168803074/job/151254506531). The dashboard logic checks covered eight replay actions, policy comparisons, reporting previews, certificate records and advisory evidence. Headless Chrome exercised the certificate and advisory panels in both themes at requested window sizes of 1440 × 900, 1024 × 768 and 390 × 844. These checks cover panel contents, interaction and horizontal overflow. They do not establish full cross-browser coverage.

The [P3 lab](ADVISORIES.md#web-server-evidence) verified imports, version changes, independent signals, decisions and earlier evidence on all three web servers. The [follow-up acceptance run](ADVISORIES.md#phase-3-acceptance) completed P3-02, P3-03 and P3-08 on the same three server types.

The [first P4 replay build](https://github.com/agit8or1/pr0tect/commit/0629528881b68bdbd06a64d7f04397621015db5e) passed 102 Python tests locally and [on GitHub Actions](https://github.com/agit8or1/pr0tect/actions/runs/49169364440/job/151256318886). The [method replay](GATEWAY.md#method-replay) reproduced all four expected counts on 1,000 synthetic events. Chrome verified the method, certificate and advisory panels at the three sizes above in both themes. The offline comparison applied no policy changes.

The separate Linux packaging check verified the P4 runtime from a clean user directory, on repeat startup and on offline restart. It rejected a modified archive. Each run reported six passing synthetic web workflows, eight monitor settings combinations, three distinct certificate roles, 124 earlier requests on a listed build, 16 incomplete inspections and a disabled honeypot with no observations. The packaging fixture remains internal pending beta review.

The [P4 and P5 acceptance record](TRIAL.md#acceptance-record) covers the restricted method format and one isolated loopback service. These scores exclude general-purpose firewall enforcement, production signing infrastructure and release approval.

The [P6 workflow](https://github.com/agit8or1/pr0tect/actions/runs/49173524334) tested [the scoped changes](https://github.com/agit8or1/pr0tect/commit/7f624ec8a95f1e846fa1ff6d229eb1c70c6ccd41) in an isolated Ubuntu environment. The same runtime passed 118 tests from a clean local checkout. The [release review](OPERATIONS.md) records separate capacity and review blockers. No pilot or production credit was awarded.

The [session build](https://github.com/agit8or1/pr0tect/actions/runs/49175625402) passed the three-server matrix, operations checks and isolated restore. The [200-connection exercise](CAPACITY.md) completed all twelve short runs. P6-05 now has the measurement tools and published comparisons. The latency misses and shared host leave target-lab credit pending. P6-08 still needs an [independent assessment](RELEASE_REVIEW.md) and durable release signing. Both items remain blocked.

[The sizing wizard](SIZING.md) adds P6-14 to the first pilot. The [local exercise](SIZING.md#wizard-verification) and [automated checks](https://github.com/agit8or1/pr0tect/actions/runs/49178560640) cover planning, input validation and offline output. The [compact workload](SIZING.md#compact-workload-evidence) is a second short, shared-host study. P6-05 and P6-08 remain blocked. Multi-process testing on a 40+ vCPU VM is tracked separately as [F5-05](../ROADMAP.md#f5).
