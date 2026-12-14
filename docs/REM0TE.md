# Rem0te patch evidence

This offline Windows lab uses a proposed, minimal signed export based on Rem0te's [inventory fields](https://github.com/agit8or1/rem0te/blob/09d556e508cd45b501f1c8848d727230976e7c1c/apps/api/prisma/schema.prisma) and [device state](https://github.com/agit8or1/rem0te/blob/09d556e508cd45b501f1c8848d727230976e7c1c/apps/api/src/patching/device-state.ts). A native exporter and independent interoperability test remain open. The command cannot request, authorize or install patches.

In an authenticated administrator session, use the following command with two independently verified Ed25519 public keys in lowercase hex. Do not take the trust keys from the packet.

```text
rem0te-check portal packet.json --approver APPROVAL_PUBLIC_KEY --reporter REPORT_PUBLIC_KEY
```

The [schema and signing bytes](../pr0tect/rem0te.py) and [synthetic packet builder](../scripts/test_rem0te.py) define the 8 KiB JSON input. Both signatures use lowercase hex. Use whole-second UTC timestamps ending in Z. The approval binds a tenant, service, instance, endpoint, specific KB, request ID, rule digest and installation window of at most 24 hours. The independently signed report binds the approval hash, endpoint and update. The check verifies historical approval at installation time. Replaying a report cannot dispatch anything.

A fresh inventory cannot substitute for a fresh patch scan or boot sample. An observation older than 24 hours yields unknown. Future data is refused. Recovery requires verified device state, effective update state, a boot after installation, all three observations after boot and no pending restart. This conservative profile handles one instance and one Windows build.

The December 14 [end-to-end exercise](../scripts/test_rem0te.py) used a temporary signed rule, fictional Windows build and loopback HTTPS origin. The retirement adapter rejected a missing retest and a pending restart. A matching inventory, verified restart and successful request then passed the existing rule retirement checks. The command only reviews evidence. Retirement through the adapter additionally checks the active rule digest and exact observed build and time. No live Rem0te event or remote deployment was exercised.
