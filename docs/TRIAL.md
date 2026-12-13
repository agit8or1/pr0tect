# Signed HTTP method trial

[Roadmap](../ROADMAP.md#p4) · [Comparison](GATEWAY.md#method-replay) · [Approval criteria](PILOT.md)

The pilot targets one HTTP method rule on one literal route of a loopback HTTPS service. The normal gateway command continues to monitor. Only an explicitly attached local trial can deny a request. A production deployment, public listener and general rule engine remain outside this exercise.

## Rule review

[Validation](../pr0tect/validation.py) binds the saved assessment, approved inventory, advisory fingerprint, service policy and one method change. A proposal must strictly narrow the current methods and match the selected synthetic workflow contract. A missing fixture, false positive, unexpected allowance, disagreement over publisher claims or excessive cost prevents signing. A separate administrator decision and a delegated Ed25519 key are required to issue a monitor bundle. Changing evidence requires another review.

The default path uses no models. The optional Linux [local worker](../pr0tect/role_worker.py) receives eight binary inputs derived from the version decision, conflict flag, presence of sources, workflow outcomes, method expansion and prior leads. The worker starts with an empty environment and loads a system call allowlist before it reads the inputs. It checks that socket creation fails. Unsupported isolation or missing reviews quarantine the assisted proposal.

The five small reference classifiers exercise research, draft selection, independent risk review, compatibility and incident triage. They have fixed prototypes or weights for the fictional contracts. They cannot generate executable rules, run tools or resolve an incident. The parent records model identifiers, source revisions and hashes, scope, assumptions and objections. This test makes no claim about the accuracy of a general AI model. Hosted models remain disconnected.

The [publisher](../pr0tect/publisher.py) accepts a separate recovery root and a signed delegation with a strictly increasing epoch. Rotation must include every earlier revocation and revoke the replaced issuer. The operator keeps the root and independent SQLite ledger outside the service backup. The ledger tracks the highest accepted revision and quarantined digests. Never initialize trust from a restored service image. Loss or rollback of the independent ledger requires separate recovery before activation.

## Local control

The [trial controller](../pr0tect/rollout.py) authenticates the local state and chains its decision history. It requires observations of both matched and allowed requests. Approval binds the exact diff, tests, service, rule, observed window and end time. The lab limits enforcement to one hour or the rule deadline, whichever comes first. One local writer manages each service. Concurrent control changes require reopening the current state.

The local operator can disable the trial, allow an owned temporary exception or roll back to the underlying monitor policy. A failed trial is quarantined. Local cancellation and absolute expiry remove only the temporary direct-source restriction. The test profile permits the direct loopback management source. It ignores forwarded identity headers. The recovery controls run inside the trusted lab process, independently of any remote controller. Loss of trust suspends the trial. An unavailable decision store can return HTTP 503. The base monitor policy provides no enforcement guarantee.

The [verifier](../pr0tect/verification.py) evaluates each declared gateway path using a locally supplied probe. It checks the endpoint, observed rule digest, revision, inspection, denial and response. Changed paths require a fresh observation. Regular checks run at five-minute intervals and evidence expires at ten minutes. A missed sample alone does not renew prior evidence. A direct or unknown path cannot earn complete coverage.

The patch review requires the original component set, fresh approved inventory, restart observations when required, a successful retest after a recorded boundary and operator review of residual exposure. The investigation stays separate. The lab tests operator-provided restart evidence. It does not attest remote machines.

## Acceptance record

The [Linux acceptance exercise](../scripts/pilot_lab.py) used Python 3.12 on Debian 13 with disposable identities and loopback TLS on December 13, 2026. The [automated validation checks](../scripts/test_validation.py), [gateway tests](../scripts/test_rollout.py) and [comparison tests](../scripts/test_simulation.py) cover additional negative cases. An administrator and a publisher are separate capabilities, both exercised by the harness. No independent person has approved a release.

| Exercise | Observed result |
| --- | --- |
| Manual and optional review | Identical candidate digest, five isolated roles, seven fixture decisions. A change denying HEAD was quarantined. The automated dual-approval test also rejected an invalid scope. |
| Bounded evaluator | 1,024 decisions in 64 batches of 16. Worst batch 34,771 ns of process CPU. Peak traced Python allocation 176 bytes. Provisional caps are 5 ms per batch and 64 KiB. Lowering either cap to zero quarantined the candidate. These figures exclude proxy and model work. |
| Signed bundle | Altered and replayed bundles rejected. An offline rotation revoked the first issuer. A fresh bundle under the replacement issuer succeeded. |
| Scope and workflows | An approved POST changed from HTTP 200 to 403 only in the selected service. Control returned 200. Sign-in, upload and JSON requests returned unchanged payloads from a synthetic echo origin. These tests exercise transport and method compatibility. |
| Verification | Verified paths changed from one to zero after ten simulated minutes and back to one after a new request. An undeclared route was never inferred to be protected. |
| Local recovery | An exception expired after reopening the controller. The independent source restriction retained its original deadline and expired. After a simulated business regression, rollback plus the first successful HTTPS request took 23.50 ms in this run. A separate error-rate regression triggered automatic quarantine. |
| Follow-up | Partial update and missing restart rejected. Both fictional instances, fresh retest and explicit residual review allowed retirement. Investigation closure remained independent. |

The [automated checks](https://github.com/agit8or1/pr0tect/actions/runs/49172479950) use their own regenerated keys, ports and timings. The local recovery figure is a single test result. The full pilot load and recovery budgets still require dedicated infrastructure.
