# Threat intelligence and IDS source management — next development work

These utilities are **management-workstation tools**, not an appliance service. Build 37 has offline NVD/CISA reference data, public CISA comparison, and a reviewed local IPv4 Observe-mode import. Do not represent workstation sync, GeoIP lookup, or passive rules preparation as an active appliance subscription, automatic blocking or full IPS. No trust key or update verifier changes.

## Public reference feed collection

Use a trusted Linux workstation and Python 3.11 or newer. Select sources explicitly after reviewing usage and redistribution terms; no provider credentials are needed for these five sources. The tool does not transmit internal addresses, user data, firewall configuration or secrets.

| Source | Reference category | Refresh target | Source |
| --- | --- | --- | --- |
| CISA KEV | Known exploitation | 60 min | [CISA-maintained mirror](https://github.com/cisagov/kev-data) |
| Spamhaus DROP IPv4 | Malicious networks | 60 min | [DROP terms and format](https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/) |
| Spamhaus DROP IPv6 | Malicious networks | 60 min | Same provider; IPv6 reference only |
| Tor exit addresses | Anonymity network (not a malicious verdict) | 15 min | [Tor bulk exit list](https://check.torproject.org/torbulkexitlist) |
| Feodo Tracker recommended | Botnet C2 | 15 min | [Feodo Tracker blocklist](https://feodotracker.abuse.ch/blocklist/) |

From the repository `os/appliance` directory:

```sh
python3 sync_intel.py --cache "$HOME/.pr0tect/intelligence" --source kev --source drop4 --source drop6 --source feodo --source tor sync
python3 sync_intel.py --cache "$HOME/.pr0tect/intelligence" status
```

Create a workstation scheduler entry invoking the first command every five minutes under a non-root user, using absolute script and cache paths. The collector itself checks each source's independent minimum sync interval, with a bounded five-minute failure retry. Do not select sources you are not authorized to use. It uses fixed HTTPS addresses, system certificate verification, no proxy or redirect, bounded reads, strict schema and provenance validation, source-local atomic files, and a nonblocking lock. The source publication time is distinct from the last successful retrieval time. Failure preserves the exact previous snapshot; missing data is not zero; stale references remain visible as stale. Duplicate Spamhaus prefixes are deduplicated while retaining all distinct SBL IDs. Empty Feodo lists require an explicit matching footer. Tor has no upstream publication timestamp: the report explicitly labels publication unknown; a successful fetch is not proof of freshness. These metadata checks are not a provider signature.

The normalized JSON under the private cache is a source review artifact; it is not nftables syntax. Never directly apply the provider's entire list. Build 37 accepts a reviewed subset of up to 256 IPv4 entries in an Observe-mode configuration draft, with a separate policy preview and confirmation. There is no automatic import job running on the appliance. In the reserved Build 38 source, private administration can import a collector status JSON (metadata only), using the Threat intelligence source-report panel. This is not present in Build 37. The import is bounded and persisted, validates source IDs, dates/counts/digests, rejects report regression, strips untrusted display/error fields and cannot write firewall policy or the appliance catalog. It is distinctly labeled workstation-reported, not an appliance sync. Generate the report with the status command redirected to a private file. IPv6 lists are reference-only; do not apply them to the IPv4 filter. Do not enable an unrestricted outbound firewall rule to fetch feeds.

## GeoIP reference import

Obtain a licensed GeoLite2-Country or GeoIP2-Country CSV archive from MaxMind through your own authorized account. Read the [official file schema](https://dev.maxmind.com/geoip/docs/databases/city-and-country/) and current license. Extract the three necessary CSV files in a private local directory; do not upload licensed datasets or license keys to the repository.

```sh
python3 geoip_reference.py --db "$HOME/.pr0tect/geoip.db" import \\
  --extracted /path/to/extracted-country-csv --edition GeoLite2-Country \\
  --published YYYY-MM-DD --licensed-input
python3 geoip_reference.py --db "$HOME/.pr0tect/geoip.db" status
python3 geoip_reference.py --db "$HOME/.pr0tect/geoip.db" lookup 8.8.8.8
```

Replace the date with the actual provider publication date. The local lookup distinguishes estimated located country from registered country, supports IPv4 and IPv6 and reports unknown instead of guessing. Invalid inputs, ambiguous overlaps, regressions, conflicting same-date replacements and partial imports fail before replacing the database. SHA-256 values describe the exact imported source files; these are not authentication of the provider. No country-based filtering is activated. Review provider freshness and license requirements before use. Do not redistribute the generated database without rights.

## Suricata management preparation

Obtain licensed rule sources (for example the community ET Open rules) using the official [Suricata-Update workflow](https://docs.suricata.io/en/suricata-7.0.14/rule-management/suricata-update.html) on the workstation. Review source licensing. Put extracted, reviewed individual category `.rules` files in a dedicated local directory.

```sh
python3 suricata_review.py --rules /path/to/categories inventory
python3 suricata_review.py --rules /path/to/categories export \\
  --category local --exclude-sid 1000002 --destination /tmp/review-candidate.rules
suricata -T -c /path/to/exact-target-suricata.yaml -S /tmp/review-candidate.rules -l /path/to/private-test-log
```

Use actual category names and SID values from inventory. The conservative single-line parser rejects ambiguous syntax, duplicate SIDs, unexpected category filenames and symlinks, and excludes all non-alert actions and several side-effectful keywords. This is **not** a complete rule sandbox or Suricata parser. The candidate is not deployed; validate all rules with the target-engine version and reviewed configuration, inspect references and external variables and test actual isolated traffic before activation. A false-positive review, staged reload and rollback workflow are still required. No inline IPS rule activation is implemented by this utility.

## Remaining work and release gating

- Appliance integration: restricted egress/service identity and TLS trust, credential vault, approved provider scheduling/import, data quotas, verified provenance, staleness and failures in dashboard with real sync state.
- Additional providers: AbuseIPDB, OTX, ThreatFox and URLhaus need provider-specific authenticated integration, terms/rate limits, and protected credentials. EPSS, ET sources and additional categories require actual provider test evidence. Tor was added after the initial provider checks; verify its live format in the re-test.
- Policy: source-owned IPv4/IPv6 sets, deduplication/expiry, exceptions, installed packet counters and Observe-to-Block approval/rollback; country-based policy needs real data-path tests.
- Suricata: per-interface rule selection, category/SID controls, suppressions, thresholds, validation, protected reload/rollback and inline IPS traffic tests. Current tool is review-only.
- Signed OS updates: restore the original signing authority for existing installations or qualify a separately enrolled authority and two consecutive upgrade/rollback tests. Do not bypass the current public-key verification.
- These utilities are work-in-progress source changes after the immutable Build 37 development ISO and have not been packaged into that ISO. The first [provider validation run](https://github.com/agit8or1/pr0tect/actions/runs/53090307509) passed CISA KEV, Spamhaus IPv6 and Feodo, marked stale publication dates as stale, and exposed real duplicated DROP IPv4 prefixes. The repaired collector has 21 local unit tests passing across reference feeds, GeoIP and Suricata review. The [live re-test](https://github.com/agit8or1/pr0tect/actions/runs/53090526597) passed every job: 21 tests, actual host Suricata engine syntax validation, CISA KEV 1,883 records (available), Spamhaus DROP IPv4 1,766 unique prefixes (available), DROP IPv6 91 prefixes (stale publication), Feodo 1 active C2 address (stale publication), Tor 1,345 addresses (publication unknown). Counts are the actual retrieved reference data, not applied policy. Stale and unknown-publication flags do not claim current protection. The actual Suricata syntax validation passed in the first workflow. Build 38 metadata report and responsive browser tests are in [source-only CI](https://github.com/agit8or1/pr0tect/actions/runs/53091013835); six report/role/installed public-key fingerprint tests and catalog availability passed locally. Latest [locked browser/source regression](https://github.com/agit8or1/pr0tect/actions/runs/53091201654) includes read-only SHA-256 fingerprint of the exact installed DER public key for signer recovery. This does not supply a signer or change verification. The [Build 38 candidate](BUILD-38.md) passed actual installed browser tests on BIOS and UEFI, including the threat snapshot and category controls. These results do not establish automatic appliance feed sync, GeoIP enforcement or active IPS. Further exact-image qualification is open. See [Build 37 evidence](BUILD-37.md).
