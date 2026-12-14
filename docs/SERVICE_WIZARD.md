# Synthetic service lab

For the managed VM use [live service protection](LIVE_SERVICES.md). The steps below describe the separate synthetic lab.

[Inventory](INVENTORY.md) · [Gateway](GATEWAY.md) · [Automated checks](../scripts/test_onboarding.py)

Use **Services → + Add service** in the live dashboard to try a complete setup. For a saved workspace, run the **add-service** command as an enrolled administrator. Both paths test one HTTPS service on IPv4 loopback. They never change public DNS, network routes, firewall rules or enforcement.

## Try it in the dashboard

From a Linux checkout with the dependencies in requirements.txt installed, run the following command.

```sh
python -m pr0tect dashboard --open
```

1. Under **Services**, select **+ Add service**. Enter a unique service ID, owner, gateway hostname, server profile and observed build. Select a stable health path. The default example works without any external server.
2. Select **Continue**, review the proposed route and select **Run tests**. To see how a failure is handled, select `/redirect` first. The wizard reports HTTP 302 and withholds the save action. Go back and select `/preview` to retry.
3. Review the results. Expand the workflow details to inspect the origin certificate fingerprint. Optionally choose a schedule under **Automatic checks after startup**. Choose **Save & start monitor** within two minutes. The wizard starts a separate listener on an automatically assigned local port and checks the saved route again.
4. Under **Service monitors**, use **Test again**, **Stop** or **Start & test**. A failed manual retest leaves the configuration available with its listener stopped. The existing IIS portal keeps its own settings.

The dashboard allows up to eight additional services. They survive page reloads and disappear when the demo exits. The dashboard uses the same synthetic origin for all three product labels. The offline replay cannot create listeners.

![Service details in the running dashboard](images/wizard/details.png)

## Save to an enrolled workspace

An administrator can select a dedicated loopback origin and a trusted CA file. Use a real lab hostname under `.test` or `.example`, or `localhost`. The origin and gateway names must differ. The origin name is used for TLS verification. Connections go to 127.0.0.1 even when a DNS name is supplied.

```sh
python -m pr0tect --state ./lab --as atlas/operator add-service
```

The wizard prompts for missing fields. The following example shows a dry run. Substitute your lab values. Use a stable GET endpoint that returns a 2xx response without credentials, redirects or changing content.

```sh
python -m pr0tect --state ./lab --as atlas/operator add-service \
  --service billing --owner "Web operations" --hostname billing.test \
  --product Nginx --build 1.24.0 --path /health \
  --upstream https://origin.test:8443 --ca ./origin-ca.pem --test-only
```

Remove `--test-only` and type `SAVE` at the final prompt to create the inventory record, first monitor policy and test evidence together. Press Enter to cancel. The CLI leaves the saved listener stopped. Start it separately after reviewing the selected port and CA.

```sh
python -m pr0tect --state ./lab --as atlas/operator serve billing --ca ./origin-ca.pem --port 9443
```

Supply `--workflows` only for a dedicated fixture implementing the [compatibility contract](GATEWAY.md#workflow-compatibility). It adds authentication challenge, redirect, cookies, delayed reply, 256 KiB upload and JSON API comparisons. The origin must opt in before those requests run.

## What a pass means

| Check | Required evidence |
| --- | --- |
| Identity and connection | A trusted HTTPS handshake for the origin and a valid temporary gateway identity |
| Health route | Direct and proxied GET requests return the same 2xx status and identical response bytes |
| Host routing | A request with an unrelated Host header receives HTTP 421 |
| Monitoring | Both fresh audit entries are present, the selected route has no matches or inspection gaps, and no events were lost |
| Save | Administrator access still holds, the review is current and unused, and neither the ID nor hostname conflicts with a current record |

The starter policy covers GET and HEAD on the selected path. Only GET is exercised by the health check. The build is operator supplied. Public listener coverage remains unknown. No production traffic is redirected. The check does not assess exploit resistance or verify that every application path is covered.

[View the mobile review screen](images/wizard/review-mobile.png)

## Automatic health checks

On a running monitor, choose **Auto checks** and select 30 seconds, 1 minute or 5 minutes. The first check runs immediately. Open **Health history** to inspect the last success, elapsed time, consecutive failures and 12 recent changes. **Check now** runs the same comparison on demand. **Off** ends the schedule and leaves the listener running. Stopping a monitor also ends its schedule.

[View automatic checks on mobile](images/wizard/health-mobile.png)

For a saved wizard service, choose a single worker and an interval of 30–3600 seconds. Start the monitor in one terminal and read the saved result from a second terminal.

```sh
python -m pr0tect --state ./lab --as atlas/operator serve billing --ca ./origin-ca.pem --port 9443 --health-interval 60
python -m pr0tect --state ./lab --as atlas/operator health-status billing
```

Checks default to off on every start. Use a stable read-only endpoint. A successful check sends two GETs, one directly to the origin and one through the gateway. It checks the approved certificate fingerprint and status, compares current response bodies and confirms the gateway decision. The check has a 12-second deadline. The next interval begins after completion. A traffic hold pauses checks. A changed profile or policy prevents further requests under the original approval.

The first failure shows **First failure**. Two consecutive failures show **Down**. A subsequent pass records **Recovered**. Check the reason before concluding that the origin is offline. A certificate change or a different response can also fail the comparison. If updates stop for more than two intervals plus the deadline, the saved result becomes stale. Graceful shutdown records a stop.

The Services page refreshes every five seconds while visible with the detail panel closed. The CLI prints local JSON state changes. The workspace keeps an authenticated summary and up to 100 transition events per service. Health history excludes response bodies. Scheduled requests stay out of ordinary request statistics. Automatic checks never stop the listener, enable blocking or send external alerts.

## Planned maintenance

For a running demo service with automatic checks enabled, open **Health history → Plan maintenance**. Leave the start blank for immediate maintenance or choose a UTC time within the next 30 days. Enter a duration of 1–1440 minutes and select **Schedule maintenance**. Only one window can be scheduled per service. Use **Manage maintenance** to cancel a future window or end one early.

[View active maintenance on mobile](images/wizard/maintenance-mobile.png)

During the window, the listener continues to handle traffic under its existing policy. The monitor suspends comparison requests, excludes the pause from pass counts and ends the previous failure sequence. It still shows certificate renewal warnings. A request already sent when maintenance starts may finish. An active pause prevents that result from counting as a new failure.

The scheduler checks for window changes every five seconds or sooner if a check is due. At the end it resumes comparisons, even if the normal interval is longer. If the origin remains offline, the first failure starts a fresh incident. A second consecutive failure marks the service down. Turning automatic checks off or stopping the demo monitor clears the demo window.

In an enrolled workspace, run the following commands as an administrator. The first starts a 30-minute pause, the second reads the status, and the last ends the pause early.

```sh
python -m pr0tect --state ./lab --as atlas/operator health-maintenance billing --minutes 30
python -m pr0tect --state ./lab --as atlas/operator health-status billing
python -m pr0tect --state ./lab --as atlas/operator health-maintenance billing --cancel
```

For a future window, add `--start` with a UTC timestamp in `YYYY-MM-DDTHH:MM:SSZ` format to the first command. CLI windows persist across listener restarts until expiry or cancellation. Start the service with `--health-interval` for checks to run. Scheduling alone never starts a listener. The workspace authenticates the window record and retains up to 100 scheduling and cancellation events per service. A damaged record raises an attention warning and leaves checks enabled.

## Review service health

Open **Services → Needs attention** to see failed checks, paused or stale monitoring, startup errors and upcoming certificate renewals first. Select **All** to restore the complete list. Unchecked services have no automatic result. A running listener alone does not establish application health.

- **Health history** gives a suggested next step for the current problem. Check the time of the last observation before taking action.
- **Recent checks** counts up to 30 automatic and on-demand comparisons. Pauses, stops and configuration changes add no samples. This is a count of observed results. It does not measure uptime.
- **Last recovery** measures the interval from the first observed failure to the next successful observation. A stale interval breaks the sequence. Actual outage times between observations remain unknown.
- **Certificate** warns when the approved origin certificate has 14 days or less remaining, even while checks pass. Confirm any replacement with the service owner. The monitor never accepts a new fingerprint automatically.

Choose **Save JSON** to refresh and download all added demo monitors, including those hidden by the filter. If a refresh fails, no report downloads. For an enrolled workspace, use the following administrator command.

```sh
python -m pr0tect --state ./lab --as atlas/operator health-report
```

The CLI reads saved observations across the current workspace without contacting services. It includes unchecked inventory entries and verifies stored summary integrity before returning a report. Both reports include service IDs, so review them before sharing. They omit hostnames, paths, upstream addresses, response data, certificate fingerprints and session credentials.

## Service dependencies

After adding at least two services, open **Dependencies** on the service that relies on another. Select the services it requires and save. To remove all links, clear the selections and save. Reopening the panel shows the saved choices and which services directly require this one.

[View the mobile dependency controls](images/wizard/dependencies-mobile.png)

For an enrolled workspace, an administrator can replace the direct dependencies of an existing service, review the report and clear the mapping.

```sh
python -m pr0tect --state ./lab --as atlas/operator health-dependencies billing --requires auth search
python -m pr0tect --state ./lab --as atlas/operator health-report
python -m pr0tect --state ./lab --as atlas/operator health-dependencies billing --clear
```

Each service accepts up to eight distinct dependencies in its own workspace. Circular paths are rejected. Reports include direct requirements, direct dependents and non-healthy observations for direct and indirect dependencies. The dashboard counts missing or unchecked observations as needing attention. A planned maintenance state appears for context without adding an outage alert. A successful application check remains successful even when an upstream service is down.

Relationships are operator supplied. A failed upstream check suggests where to investigate and cannot establish causation. Relationships never initiate probes, change policy or silence alerts. The workspace authenticates the mapping and retains up to 100 change events per service. Exported reports include linked service IDs.

## Planned extensions

- **Before cutover** — verify DNS and certificate deployment from a separately authorized test client, check for alternate paths, and preserve a rollback plan.
- **Protocol-specific setup** — offer appropriate checks for SSH, RDP, RD Gateway, mail and DNS as their adapters pass compatibility testing. Keep encrypted session contents and unobserved authentication results explicitly unknown.
- **After cutover** — verify the public route independently and deliver failure and recovery alerts to an approved destination. Require separate approval for blocking.

## Verification

Run `PYTHONPATH=. python scripts/health_lab.py` for a two-minute local exercise. It pauses checks for one minute, takes an origin offline and verifies failure after expiry, recovery and continued responses from an independent service. The [scheduled checks](../scripts/test_health_watch.py) also cover concurrent traffic, disabled accounts, changed approval, paused traffic, timeouts, stale results and history integrity. Chromium exercised opt-in scheduling during approval, immediate checks, filtering, maintenance validation and early cancellation, JSON downloads and stopping checks at desktop and phone widths.

On December 14, 2026 Chromium exercised the live dashboard at 1440 × 900 and 390 × 900. Both layouts rejected a redirect, accepted the corrected path, discarded an earlier review after editing, tested all six workflows, started a monitor, rechecked it, stopped and restarted it, retained it on reload and canceled a second setup. The separate [Python checks](../scripts/test_onboarding.py) reopened a saved workspace and verified that a failed audit write left no profile or policy behind.

The [three-server run](https://github.com/agit8or1/pr0tect/actions/runs/49308182380) tested each server independently. The CI adapter used an ephemeral gateway certificate. Each fixture opted into the workflow contract. The mismatch test kept the correct TLS server name and changed only the HTTP Host header.

| Server | Health route | Unrelated host | Matched workflows |
| --- | --- | --- | --- |
| [IIS on Windows Server](https://github.com/agit8or1/pr0tect/actions/runs/49308182380/job/151718231733) | 200 | 421 | 6 of 6 |
| [Apache on Ubuntu](https://github.com/agit8or1/pr0tect/actions/runs/49308182380/job/151718231850) | 200 | 421 | 6 of 6 |
| [Nginx on Ubuntu](https://github.com/agit8or1/pr0tect/actions/runs/49308182380/job/151718231974) | 200 | 421 | 6 of 6 |
