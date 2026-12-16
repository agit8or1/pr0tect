# HTTPS upload protection · beta.17

## Activate on a private test gateway

1. Take an encrypted VM snapshot. Follow [the upgrade guide](UPDATE_CHANNELS.md) and confirm the version at the bottom of the menu. Existing services retain their previous behavior. Upload inspection starts off.
2. Open **Threat Intelligence → Upload protection** or select **Malware signatures** on the dashboard. On Ubuntu 24.04 amd64 select **Set up private scanner**. This authorizes downloads from Ubuntu and ClamAV. Leave the page open for status or return later. No customer file goes to the update servers.
3. Wait for an engine version, signature count and three verified database revisions. Open **Database revisions and SHA-256** for file details. A ready worker alone checks no services.
4. Select a running HTTPS service and choose **Monitor this service**. In monitor mode, detections and inspection errors are recorded. The existing network, custom and WAF policies still decide whether to forward. Use only approved test data on a disposable origin.
5. Check **Traffic log → Upload checks** and **Malware matches**. Test ordinary uploads used by the application. Confirm that blocked traffic does not reach the origin. Treat detections, parser restrictions and incomplete checks separately.
6. Choose **Block unsafe uploads** for that service when appropriate. A finding or scanner restriction returns HTTP 403. Unsupported form framing returns 400. An unavailable scanner, changed binding, timeout or saturated queue returns 503. No request body requiring a blocking decision is forwarded before the check. Healthy requests must still pass the normal WAF. A clean malware verdict cannot override a WAF denial.

## What the numbers mean

| Indicator | Source | Interpretation |
|---|---|---|
| Malware signatures | Sum of engine load counts for verified main, daily and bytecode databases after compilation | Content checks available in the running local scanner. These counts do not estimate distinct threats, CVEs or exploits. |
| Loaded attack signatures | Ready ModSecurity workers | Distinct attack-tagged OWASP SecRule IDs. Update via [signature management](UPDATE_CHANNELS.md#signature-updates). |
| Managed templates | Signed path packs | Service restrictions available for selection. [Review the scope](BETA16.md). |
| CVE and KEV records | Local intelligence feeds | Vulnerability and exploitation records used to assess software versions. |
| Assigned services | Persisted service policy bindings | Check each service for stopped listeners, changed bindings or monitor mode. |

The gateway reads the [libclamav engine](https://docs.clamav.net/manual/Development/libclamav.html) count. A download header may include signatures the engine skips. The dashboard shows setup, loading or unavailable when there is no ready scanner. It does not substitute a saved count. Assignment counters cover this process since startup or assignment. Traffic log retains the latest 1,000 listener decisions since startup. Decisions record the verdict, mode and elapsed time without request bodies, filenames or matched content.

## Resources and update behavior

- Allow about 2.5 GiB of additional free RAM for setup and replacement, 512 MiB of free disk space and adequate CPU for compilation. A replacement may overlap the active worker. The memory check is best effort. Retest under representative concurrency. Do not assume the measured numbers are throughput guarantees.
- The private setup downloads three release-pinned Ubuntu packages, checks SHA-256 and extracts them under gateway storage without running package scripts. It needs dpkg-deb, DNS and outbound HTTPS. No system packages are changed or additional listener opened. The pinned engine is ClamAV 1.5.5 from Ubuntu noble-security. A future engine refresh needs a reviewed application update. If an archive disappears, installation fails closed. Do not substitute unverified packages.
- [FreshClam](https://docs.clamav.net/manual/Usage/SignatureManagement.html) checks for updates every six hours after successful private sync. **Sync now** requests another check. Private mode requests full signed CVD archives. The update job stages files and the isolated engine checks detached signatures, package revisions and hashes. It compiles the candidate and scans a benign control before switching. A failed update keeps the working scanner when one exists. The gateway can reload the last selected private database without downloading it again. Verify the daily publication date. Older than 72 hours triggers a warning.
- If an administrator already maintains compatible ClamAV 1.5.x system files, **Use system databases** is available when the expected directories exist. The gateway watches for changes. The administrator must maintain these files separately. Missing or ambiguous archives and missing detached signatures prevent loading. Full CVD archives were tested. Incremental CLD compatibility was not established.
- After restart, blocking services refuse request bodies while the worker loads. A single serialized scanner accepts at most eight active or waiting requests. Each request has a five-second inspection budget including queue time. The worker limits expanded scanning to 32 MiB, individual files to 16 MiB, nesting to 12 and contained files to 256. Treat excess limits and encrypted content alerts as scanner restrictions.

## Boundaries and rollback

Only nonempty buffered request bodies on assigned, terminated HTTPS services are eligible. The existing 1 MiB request limit remains. Ordinary body bytes or up to 32 nonempty form parts are submitted locally. Multipart parsing accepts a restricted unencoded form-data subset. Nested MIME, transfer encodings and additional part headers can be rejected. Raw scanner input does not reconstruct arbitrary base64, JSON fields, application encodings or a file split across several requests. No response, TCP passthrough, RD Gateway or UDP content is scanned. A clean verdict cannot prove safety. The scanner is a separate local process running as the gateway account, not a VM sandbox.

To stop blocking, switch the assignment to monitoring. To remove inspection, choose **Remove assignment**. Remove all assignments before **Stop scanner**. This pauses automatic checks and leaves downloaded files in private storage. Suspending virtual patches is independent of upload inspection. The existing intelligence state gains an optional uploads section with switches, assignments, database revisions and sync times. No SQL migration is required. Older builds cannot enforce these assignments. For application rollback use the matching VM snapshot and verify routing before sending traffic.

## Isolated evidence · 16 December 2026

ClamAV 1.5.5 loaded **3,628,258 signatures** on this test VM. Main revision 63 contributed 3,287,027, daily revision 28213 contributed 341,151 and bytecode revision 339 contributed 80. Compilation and readiness took 21.67 seconds in one measured run. Resident memory was 1,014,048 KiB. Counts change as new databases arrive.

The managed HTTPS integration test used a loopback TLS origin with independent receipts, native CRS and the harmless EICAR antivirus test string. Monitoring logged and forwarded the test form. Blocking denied raw and form submissions without origin receipts. Clean JSON and multipart controls reached the origin. A clean plain-text request was separately blocked by CRS policy. A killed worker caused 503 without an origin receipt. A corrupted detached signature was refused while the previous worker continued detecting the test file. Assignment persistence and failed settings writes were checked.

Chromium tested private setup, readiness, signature counts, monitoring, blocking, service removal and stopping. A separate private update exercise loaded the saved database and completed a FreshClam refresh with a replacement worker. No customer route, live service or firewall was changed.

On an isolated checkout use the project Python environment with `PYTHONPATH=.:scripts`. For the optional native test set `PR0TECT_AV_DB` and `PR0TECT_AV_CERTS` to verified database and certificate directories, make libclamav.so.12 available, then run `python -m unittest test_uploads`. The optional `PR0TECT_CHECK_UPLOADS=1 python scripts/check_gateway_ops.py` browser run downloads packages and databases, uses temporary application state and writes evidence in the checkout. Respect distribution service rate limits.

The full Python suite ran 536 distinct tests across three shards with the native upload database enabled. 527 passed, 9 skipped and none failed. Skips covered six optional protocol and application labs, Docker, the ISO provider and disposable system installation. The separate browser validation recorded 28 passing cases and four unscored observations. Fresh application installation and the managed operations browser run passed. These results do not establish production throughput or Windows client compatibility.
