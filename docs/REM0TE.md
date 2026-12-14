# Rem0te patch evidence

This offline Windows lab uses a proposed, minimal signed export based on Rem0te's [inventory fields](https://github.com/agit8or1/rem0te/blob/2611a52c559c348780004361dceca117c39cf8c7/apps/api/prisma/schema.prisma) and [device state](https://github.com/agit8or1/rem0te/blob/2611a52c559c348780004361dceca117c39cf8c7/apps/api/src/patching/device-state.ts). The offline exporter runs with Rem0te patch functions. The command cannot request, authorize or install patches.

In an authenticated administrator session, use the following command with two independently verified Ed25519 public keys in lowercase hex. Do not take the trust keys from the packet.

```text
rem0te-check portal packet.json --approver APPROVAL_PUBLIC_KEY --reporter REPORT_PUBLIC_KEY
```

The [schema and signing bytes](../pr0tect/rem0te.py) and [synthetic packet builder](../scripts/test_rem0te.py) define the 8 KiB JSON input. Both signatures use lowercase hex. Use whole-second UTC timestamps ending in Z. The approval binds a tenant, service, instance, endpoint, specific KB, request ID, rule digest and installation window of at most 24 hours. The independently signed report binds the approval hash, endpoint and update. The check verifies historical approval at installation time. Replaying a report cannot dispatch anything.

A fresh inventory cannot substitute for a fresh patch scan or boot sample. An observation older than 24 hours yields unknown. Future data is refused. Recovery requires verified device state, effective update state, a boot after installation, all three observations after boot and no pending restart. This conservative profile handles one instance and one Windows build.

The December 14 [end-to-end exercise](../scripts/test_rem0te.py) used a temporary signed rule, fictional Windows build and loopback HTTPS origin. The retirement adapter rejected a missing retest and a pending restart. A matching inventory, verified restart and successful request then passed the existing rule retirement checks. The command only reviews evidence. Retirement through the adapter additionally checks the active rule digest and exact observed build and time. No live Rem0te event or remote deployment was exercised.

## Native state verification

The December 14 [cross-language check](../scripts/rem0te_lab.py) used Node 24 and the hash-pinned devicePatchState and updateState functions from [Rem0te](https://github.com/agit8or1/rem0te/tree/2611a52c559c348780004361dceca117c39cf8c7). It loaded the pure logic without the API or its network dependencies. The [adapter](../scripts/adapters/rem0te.mjs) takes one trusted, normalized target and its matching inventory and scan. The caller must obtain these from the same scoped job and supply the approved KB mapping. The reporter signs the result independently of the approval.

Python accepted the signed effective update, held missing installation history and a reoffered update, flagged a pending reboot and classified stale inventory as unknown. The exporter rejected an invalid signature, a different job and an unrelated device. These synthetic records exercise interoperability only. The lab obtains a disposable public key from its own child process. Operators must pin the reporting key independently.

```sh
PYTHONPATH=. python scripts/rem0te_lab.py ../remote-ref
```
