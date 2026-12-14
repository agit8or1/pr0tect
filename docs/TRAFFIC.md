# Emergency traffic controls

[Gateway](GATEWAY.md) · [Worker pool](WORKERS.md) · [Automated checks](../scripts/test_traffic.py)

The local HTTPS lab starts with monitoring and no new pauses. A previously confirmed pause survives a gateway restart. An administrator can stop forwarding for one service during an incident, or open a recent alert and limit the pause to related requests. Blocking applies only to requests that pass through this gateway. It does not change the firewall, close a public port, recall requests already forwarded or affect other services.

## What an administrator can select

| Selection | What receives HTTP 503 before forwarding | Duration |
| --- | --- | --- |
| Traffic type | The observed HTTP method on the exact configured route, across clients. Query values are ignored. | 5, 15, 30 or 60 minutes |
| Observed source | The same client address on any route in this service. Shared NAT and proxy addresses may represent several users. | 5, 15, 30 or 60 minutes |
| Signature | Requests matching the same built-in rule across routes or the same [custom rule](CUSTOM_RULES.md) on its configured method and route. A skipped JSON check cannot trigger that signature. | 5, 15, 30 or 60 minutes |
| Entire service | Every otherwise eligible inbound request to that service, including health checks and legitimate clients. No alert is required. | Same choices or until manually resumed |

A source is derived from the connected peer. Only configured trusted proxies can supply the forwarding chain. If the client cannot be resolved, the source option is omitted and an address-specific pause cannot match it. The controller compares keyed service-specific tags. It displays only a short tag and stores no raw client address in the pause record.

## Responding to an alert

The local app lists up to 128 recent detections for 15 minutes. A local notification can include a review link, at most once per rule per minute. The link contains a random observation reference in the URL fragment. It carries no session or authority to change traffic. The link works only on the gateway host. Expired observations, policy changes and restarts invalidate links.

The persistent gateway's optional administration listener binds only to IPv4 loopback. A local administrator authenticates with the workspace credentials and second factor. A one-use terminal code lasts two minutes and creates a five-minute in-memory browser session for that operator and service. The disposable synthetic dashboard uses its own temporary session. Anyone with access to that disposable listener can operate the fixture. Offline reports cannot change traffic.

Changes require a reason, a preview and the exact hostname. Each preview is bound to the current session and revisions, expires after 60 seconds and can be submitted once. Same-origin POST requests perform the actions. Releasing one pause leaves other pauses and the underlying policy in force. The local administration path stays separate from protected traffic.

## Optional repeat detection

Automatic response is off by default. An administrator can arm one alert selection for 15 minutes. The third further matching detection in a rolling 60-second window starts one timed pause and stops that request. Clean traffic does not count. Once triggered, all matching requests are paused, including otherwise legitimate requests in the selected scope. A trigger cannot stop the entire service. The operator can cancel an armed trigger or release a pause early. There is no automatic extension.

The supervisor shares active controls across workers. It checks every new request, including requests on existing sessions, and rechecks changed controls before the first upstream write. A service allows 32 simultaneous pauses and armed triggers. The controller commits an authenticated change record before changing its live state. Failed manual writes leave the old state intact. If a trigger cannot be recorded, the triggering request is refused and the error counter increases. A future match may retry. Each request checks expiry even if the audit store is busy.

The latest authenticated snapshot restores active pauses and armed triggers. Partial counts, recent alerts, sessions and preview tickets are in memory and reset when the supervisor restarts. Do not rely on a local database to detect removal or rollback of the entire history.

## Lab verification

On December 13, 2026, synthetic Linux clients exercised one gateway and a two-worker pool. An existing HTTP/2 session and two new connections received 503 during a service stop. The test origin saw one initial connection and no further connection until release. A signature trigger spanned workers and the resulting pause survived a supervisor restart. Tests also covered source isolation, method and route separation, a change during origin setup, timers, replay, permissions and audit failure.

A browser check at desktop width and 390 pixels covered alert review, copying a review link, incorrect hostname rejection, arming, cancellation, manual stop, release and an expired link. These checks used local synthetic traffic. Remote mobile access, external notifications and deployment approval remain outside this lab.
