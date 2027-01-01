# Build 41 — development candidate, qualification pending

Distinct unsigned development ISO candidate derived from exact Build 40 (immutable authenticated artifact). Replaces only `ui.py`, `router.py`, and media version; retains the existing dashboard, boot trust, kernel and all other archive contents. Not a clean full-source rebuild.

## Management response-body timeout

A native Windows 10 client negotiated TLS 1.2 on Build 40, received HTTP headers and a tiny error body, but the normal login body stalled. DF probes showed a 1,400-byte path worked while 1,500-byte packets needed fragmentation. Exact dropping hop not established. No private client details published.

The [routed source regression](https://github.com/agit8or1/pr0tect/actions/runs/53182010056) passed all 26 tests and reproduced a 1,400-byte PMTU blackhole. Both scoped related feedback and listener-local 1,200-byte MSS restored complete login and authenticated dashboard. The existing TLS/authentication/update trust and management scope are preserved. [Windows Server native Schannel regression](https://github.com/agit8or1/pr0tect/actions/runs/53181824482) passed; actual Windows 10/11 desktop browser target evidence remains open.

Build qualification must verify exact base and final binary, both BIOS and non-Secure-Boot UEFI optical installs, full response lengths, TLS/authentication, dashboard and actual installed routed TAP path with 1,400-byte MTU and suppressed upstream PMTU feedback. Complete remaining exact-image gates and independent re-download before permanent publication. No authorized signed update package, no RC1 or production claim. Do not overwrite existing installations.
