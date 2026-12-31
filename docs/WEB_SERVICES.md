# Add an HTTPS service

HTTPS is the default for both HTTP/1.1 connections. Use an isolated network with a test site while the [release hold](TEST_READINESS.md) remains in place. The authenticated systemd dashboard opens on **Web services**. The foreground demo and exported report have no live setup controls.

On a new installation, open the private setup link to choose an administrator username and password. Scan the QR code once. If the form reports an error, check the highlighted message, enter both passwords again and use the current code from the same authenticator entry. The username stays in the form. Keep the setup link and enrollment key private.

1. Choose **Add service**. Enter the site's DNS name and the private IPv4 address of a separate web server. The DNS name is used for both TLS verification and the HTTP Host header. The gateway dials the supplied address directly.
2. Start with **Monitor only**. Choose **Read only** for GET and HEAD or **Forms** to also allow POST. A request outside that list or a body over 64 KiB counts as a match. **Block violations** rejects a match with HTTP 403 before contacting the server. The base policies do not detect attack signatures. The optional basic request indicator pack is selected by default for new routes in monitoring mode. Configure additional live request rules on the saved service. Lab rules, reports and emergency controls apply only to Atlas.
3. Verify the management connection before uploading the gateway's PEM chain and matching unencrypted private key. Use an isolated test identity. Under **Advanced**, change the server port (443) or private listener port (8443) or add a private issuer for server verification. Each listener needs its own port from 1024 to 65535, excluding management port 8787.
4. **Check connection** validates uploaded TLS files (HTTPS only), then checks that the gateway port can be bound, without listening or reserving it. If a port is occupied, correct the highlighted port and retry; no destination request is sent. If the port is free, it sends a HEAD request to the selected health path without credentials and never follows redirects. The default is /. Under Advanced, choose a known safe endpoint such as /health if your home page is not representative. Only literal paths up to 128 characters are accepted; no full URL, query, fragment, traversal or encoded characters. Do not use a path containing secrets. The selected path appears in the review; it changes destination checks only, not client request routing. Review the HTTP status. A login challenge or a redirect can mean TLS succeeded while the application still needs a separate functional test. The unused review expires in two minutes; **Edit settings** cancels it and keeps your form entries, while **Cancel review** discards the form and releases the review. If cancellation cannot be confirmed, the review still expires. If the connection fails, correct the indicated setting, then choose **Check connection** again. The form retains your choices while it stays open.
   Use separate files, each at most 20 KB: the leaf certificate followed by any intermediate certificates in the chain (at most 16 certificates), one unencrypted matching private key, and optionally the public CA certificate(s) for the destination. Do not upload a combined certificate/key file or an end-entity certificate as a private CA. A wrong key highlights the key file; a mixed chain or CA bundle highlights that file. Correct just the file and retry; no connection or review is created on file validation failure. The gateway certificate and destination CA have different roles. Keep the other entries unchanged.

5. Review the addresses and policy, then start the listener. Starting rechecks the destination and must bind the port successfully; a different process may have taken it since review. On success this saves the route and opens the selected port on the VM's private address. No DNS or firewall changes are made. Requests sent directly to the server bypass the gateway. If the start response is unconfirmed, the form retains your entries and offers **Check saved services**. This reads status only. If a service already uses the reviewed port, choose **View saved services** and verify its destination and mode; the status cannot prove which request created it. If status is unknown, retry the status check, not Start. If no active or paused service appears, check any stopped entries and wait for the earlier review to expire if still uncertain. Another connection check only prepares a new review.
6. From an isolated client, send a normal request to the gateway using the configured hostname and port. Select **Refresh** and confirm the forwarded count increases. Test the site's normal workflows before switching modes. **Switch to monitoring** keeps forwarding. **Pause service** closes the listener but preserves its settings. **Remove permanently** ends active connections and deletes the saved route. Restore client routing first.

## Add an isolated HTTP service

Choose **Add service** and explicitly select **HTTP on both connections (unencrypted)**. Use only an isolated private network with synthetic data. Anyone with access to either network path may read or modify traffic. Never use this mode for passwords, session cookies or sensitive data. The administration dashboard continues to require HTTPS.

The server and listener ports default to 80 and 8080. Review both under **Advanced**. Switching to HTTP clears selected certificate files. Check the destination, confirm the plaintext warning and start monitoring. Send a normal request and a policy violation through the listener before enabling blocking. HTTP supports the same request checks, saved rules and traffic counters as HTTPS. The protocol persists through restart and route backup. HTTPS checks never retry over plaintext.

For a refused connection, verify the destination process and port. For a timeout, check routing, firewall rules and server response time. For a TLS error, check server identity, trust, protocol and port before retrying.

## Restrict client networks and countries

Open **Source controls** on a monitoring listener. Enter one IPv4 network in CIDR format per line in **Allowed IPv4 networks** or **Reputation deny list**. The first list limits who may connect when filled. A reputation match still counts even when a network appears on both lists.

For offline GeoIP filtering, enter one network and a two-letter code per line separated by a comma. More specific mappings take precedence. Enter allowed codes on separate lines. A nonempty country list treats unmapped clients as violations. Empty country and network allow lists impose no restriction. Each field accepts up to 256 entries. Keep the mappings and reputation list current. No external lookup runs.

Choose **Save source controls**, send test traffic from allowed and restricted clients and refresh. Inspect the counters under **Source controls**. A request can match multiple categories but increments the overall match count once. Blocking refuses a match before forwarding. Clear all four fields and save in monitoring mode to remove the controls. Editing requires monitoring, which suspends blocking for the entire service.

The listener uses the direct socket peer. A load balancer or upstream proxy can make many users appear as one address. Forwarding headers do not change this decision. These settings apply to the selected listener only. The management access policy is separate.

## Protect a specific endpoint

Open **Request rules** on a monitoring listener. Choose the path and method. Select **Add rule**. Up to 16 rules can be saved per service.

- **All GET requests**, **All HEAD requests** and **All POST requests** match every request with that method at the exact path. Use this as a temporary restriction while repairing an endpoint. GET and HEAD need separate rules.
- On a **Forms** listener, choose the JSON option for POST and enter a required field name such as `order_id`. The rule matches non-JSON media, malformed JSON, duplicate names, missing fields and values of the wrong type. The body must be a UTF-8 JSON object with a string at that field. Other fields are allowed. Encoded bodies or bodies larger than 64 KiB count as unavailable for inspection.

Send allowed and disallowed test requests through the listener. Refresh to check the rule counters. Choose **Enable blocking** only after verifying the expected matches. Blocking refuses matches and unavailable JSON bodies with HTTP 403 before forwarding. Each counter covers the listener lifetime, including earlier rules. To edit or remove rules, switch to monitoring first. This suspends policy blocking for the entire listener.

Paths are case-sensitive and exclude the query string. Matching uses the path as received without decoding or rewriting. A server that accepts alternate paths may still expose the same resource. These rules cannot establish comprehensive attack coverage. Builds without live rule support may refuse to restore a listener with saved rules. Test rollback separately.

## Review basic request indicators

New services have the **Basic request indicators** checkbox selected in the wizard. Existing services remain unchanged. You can clear it when adding a service or use **Request indicators** on a saved monitoring listener to enable or disable it.

The versioned basic-v1 pack checks three narrow patterns: parent-directory path segments, script markup and the SQL UNION SELECT phrase. It checks the request target (including query) and uncompressed UTF-8 JSON strings and field names, URL-encoded forms, or plain text bodies up to 64 KiB. It checks ASCII case variants and up to two percent-decoding passes. JSON parsing preserves repeated names and checks at most 2,048 values or names. It does not rewrite the forwarded request.

The counters show how many requests were screened, how many matched at least one indicator, how many bodies were unavailable, and the count for each pattern. Counts cover listener lifetime, including previous settings, and reset on restart. A request can match multiple indicators but counts as one policy match. No matched payload or value is retained by this pack. A valid connection probe does not increment any client counts.

Monitoring records matches and forwards requests. Blocking refuses matching requests before contacting the destination. A body that is compressed, unsupported, malformed or outside inspection limits is counted as unavailable. This pack alone does not block such a body. Method, size, source and configured JSON rules may still refuse it. Request headers, responses, file uploads, opaque transports, comprehensive normalization and other exploit patterns are outside its scope. There is no CVE-specific signature feed, automatic threat update or claim of full WAF coverage. Legitimate content may match these patterns. Test application workflows in monitoring mode before enabling blocking.

The saved pack survives restart and encrypted route recovery. A candidate selected through the UI must declare support in its verified package metadata when a saved route has the pack enabled, including stopped routes. An older build without support cannot be selected through this UI while the pack is saved. Keep protection intact; do not turn off protections merely to force a downgrade. During a staged software switch, adding services, pausing, resuming, changing the indicator pack, adding rules and changing source controls wait until the next build starts. Monitoring mode and removal remain available. A manual repair or rollback outside the UI still needs a separate compatibility and offline recovery rehearsal.

## Read the live dashboard

**Live web totals** uses the saved web listeners. A new installation starts at zero. **Listening** counts active listeners, **Stopped** includes failed starts and **Enforcing policy** counts only running listeners in blocking mode. Choose **Refresh** after sending a client request. A successful **Check server** alone leaves the traffic counters unchanged.

### Destination health

After starting a listener, pr0tect checks the configured destination about once a minute. The check is a direct HEAD request to the saved health path (default /), using the saved private address, server port and DNS name (including TLS verification in HTTPS mode). It does not send credentials, follow redirects, traverse the gateway listener or count as client traffic. The scheduled checks use at most four concurrent connections, each with a four-second limit. Paused or stopped listeners are excluded; stopping a route also cancels its pending check. A failed check does not change the saved policy, route or client blocking mode.

Choose **Refresh** for a current dashboard snapshot or **Check server** to retry immediately. The **Needs attention** total includes inactive listeners that stopped unexpectedly, unknown/stale/failed checks, destination responses needing review and last traffic warnings. Intentionally paused routes count separately.

| Destination label | Meaning |
| --- | --- |
| Destination responding | The root path returned a recent HTTP 2xx. Test actual application workflows separately. |
| Review destination response | The destination replied, but returned a non-2xx status below 500. Follow the status-specific advice. |
| Check failed | The destination was unreachable, could not be verified, returned HTTP 5xx or the check could not complete. Check the server and retry. |
| Status unknown / Check stale | No completed check yet or the last completed check is at least three minutes old. Do not infer health from an earlier result. |
| Checks inactive | The listener is not running. Restore it before relying on automatic checks. |

The destination result and last client request are independent. A responding destination with no client traffic may mean that DNS or routing does not yet point to the gateway. Automatic checks do not confirm that the public route is reachable, authentication works, or protection is comprehensive. Check the snapshot time; the UI refresh is manual so it does not discard unsaved rule or certificate inputs.

- **Responses relayed** counts forwarded server responses, including upstream errors. Check the response itself to confirm application success.
- **Matched policy** counts a request once even when both method and size match. A monitored match can also be forwarded. **Denied by policy** counts policy refusals. Do not add these three totals together.
- **Request errors** includes protocol and exchange failures. Review the individual listener and check the destination before changing policy.

Totals cover each listener since its latest start. Paused and removed listeners do not contribute to the counters. Resuming starts new counters. Restart clears all counts. The separate demo lab cannot populate this view.

### Verify client traffic

On an active service choose **Verify client traffic**. Wait for the starting count, then use the displayed address and gateway IP with test-only name resolution on an isolated client. For HTTPS, use a trusted test certificate for the saved name; do not ignore certificate warnings. For HTTP, do not submit credentials. Do not change public DNS or send production traffic to this preview.

The panel reads the authenticated status endpoint every three seconds while visible. It does not generate traffic, probe the destination, or modify policy. **Accepted HTTP requests** counts HTTP requests parsed for the configured host on that listener, after TLS identity checks where applicable. Responses relayed, policy denials and other errors are separate lifetime counters; the panel shows the change since the starting snapshot. Concurrent clients and requests already in flight can change these counts, so they cannot identify an individual request or guarantee application success. A malformed request, failed handshake or wrong hostname may not increase the accepted count.

If the status cannot be read, the panel clears the displayed counts and shows unknown. Retry **Refresh now**. If the listener restarts, use **Start new observation**; counters from different instances cannot be combined. Close the panel and refresh the services list for a current overall snapshot. A responding destination with no client requests is not evidence of live protection. Test a normal workflow and an expected policy refusal in isolation before considering broader testing.

## Interpret a connection check

| Result | Next check |
| --- | --- |
| Redirect | Verify the intended destination from an isolated browser. The probe stops at the first response. |
| 401 or 403 | Confirm the site requires authentication and test sign-in separately. The probe sends no credentials. |
| 404 | Verify the public name and open the application's normal path. The probe only checks the root path. |
| 405 | Test GET in a browser. The server may reject HEAD. |
| 429 | Wait before retrying and check server rate limits. |
| 5xx | Check the destination application's health before starting the listener. |

During review and on the service card, the gateway certificate warning begins 30 UTC calendar days before expiry. Refresh for current information. Check the certificate's exact expiry time before scheduling maintenance. The warning does not perform renewal.

## Limits and recovery

Both modes reject unsupported protocol upgrades, malformed requests, oversized headers and requests above 1 MiB. Responses are buffered up to 4 MiB. Each service allows 16 active connections. A request has a 12-second exchange limit. Clients explicitly sending Connection: keep-alive can make up to 32 sequential requests, with five seconds to submit each subsequent request. Every request uses the current policy. Denials close the connection. HTTPS can reuse a verified, length-delimited upstream session only within the same client connection. Requests are never retried automatically. There are 16 service slots. Streaming, WebSockets, direct certificate issuance and HTTP/2 are outside this wizard's scope.

Configuration and unencrypted TLS keys persist in the service account's private directory at /var/lib/pr0tect/web-services. Restrict access to the VM and its backups. Restart restores active listeners and resets counters. Intentionally paused listeners stay inactive. Destination health starts unknown until a check completes. Choose **Check server** or wait for an automatic check. This tests the destination only. **Last client request** records a request reaching the listener even if it was blocked. Check the snapshot time and choose **Refresh** to see newer results.

If a saved listener cannot restart because its port is occupied, resolve the conflict and choose **Retry start**. This checks the destination again and reopens the saved port with the original policy. A failed retry preserves the settings and key. **Keep paused** prevents a failed listener from restarting and lets you choose another gateway port without deleting the service. **Remove permanently** deletes both. Rolling back to a build without the wizard stops these listeners.

## Pause and resume a service

Use **Pause service** in Web services when you need to stop forwarding temporarily. Confirm the interruption first. This closes the listening socket, cancels active gateway exchanges and saves the inactive state. Requests that already reached the destination cannot be undone. The destination, gateway port, certificate/key, source controls, request rules and selected monitoring or blocking mode remain saved. It does not modify DNS, firewall rules or direct access to the destination. Clients routed through the listener will lose access until it resumes.

A paused service appears separately from a failed listener and contributes no traffic or blocking counts. Its gateway port is reserved within pr0tect, but another application outside pr0tect may occupy that port. To reopen it, choose **Resume service** and confirm the saved mode. pr0tect checks the destination and its certificate (HTTPS), binds the saved port, commits the active state, and only then admits gateway traffic. If any check or save fails, the service stays paused. Correct the destination or port conflict and retry. Resuming resets listener counters. Check client traffic and normal workflows from an isolated client.

If a blocking rule interrupted a legitimate workflow, a paused blocking service also offers **Resume in monitoring**. Confirm the change only if you intend to reopen the website without policy blocking. The same destination and certificate checks run, the same port is opened, and source controls, request rules and indicators are retained. Matches are counted but forwarded; invalid HTTP requests and other protocol/transport limits are still refused. The new monitoring mode is saved only if resumption succeeds. A failed connection, occupied gateway port or storage error leaves the original blocking mode saved and the listener paused. Verify normal workflows and expected policy matches from an isolated client, adjust the rules if needed, and choose **Enable blocking** when ready. Monitoring is less restrictive than blocking and does not make an internet-facing service safe. Ordinary **Resume service** always keeps the saved mode.

On a paused HTTPS listener, **Replace certificate** updates the saved identity without opening the port. The issuer hook can also renew its saved identity. A paused route stays paused across service restart and encrypted route backup/recovery. A candidate selected through the UI must declare pause support when paused routes exist. Do not resume a listener merely to force an older build. Manual repair and rollback require separate compatibility and recovery checks. While a software change is staged, pause and resume are unavailable until the next build starts; removal and switching active listeners to monitoring remain available.

This control is an interruption, not transparent failover or emergency bypass. The operator must decide how clients reach the service during maintenance.

### Change a paused destination

When a website moves to a different private server address or port, pause its listener first (or choose **Keep paused** if the listener failed to restore). Open **Change destination** and enter the replacement address and port. For example, move HTTPS from a test server at `10.0.0.20:443` to a test server at `10.0.0.21:443`. The website's DNS name, gateway port, protocol, client-facing certificate/key, request rules and selected protection mode stay unchanged. Destination trust is kept unless you explicitly change it.

If an HTTPS destination has changed certificate authority, expand **Advanced · Destination TLS trust**. The default is **Keep current trust**. Select **Use a new private CA** and upload a PEM bundle containing only public CA certificates (at most 16 certificates and 20 KB, no keys or leaf certificates), or explicitly choose the **system trust store** if the destination identity should be verified against that store. The latter may trust more issuers. Use a CA bundle obtained from a verified source; do not use a certificate downloaded from an untrusted server as proof of identity. Neither option disables hostname or certificate verification or changes what certificate clients see. HTTP services do not offer a CA choice.

Choose **Check and save destination** and confirm. The check sends HEAD to the selected destination health path directly without credentials, follows no redirects and uses the saved website identity and selected destination trust. To correct a health path, pause the service, open Change destination, keep its address, port and TLS trust, and change only the health path. A failed change keeps the previous path and settings. Save / explicitly to restore the default only if that check succeeds. Only a successful check saves the settings. A failed validation, connection or storage write preserves the old saved destination and leaves the listener paused. Correct the field and retry. An uncertain management connection requires refreshing to confirm which destination was saved. A response from the new server is not proof that the application works or that the route is ready for clients.

After a successful save the service still has no listener. Review the checked HTTP status and destination address, then choose **Resume service** when ready. Resume checks the saved destination again and preserves the selected policy. Verify an actual client request through the gateway. The new destination, trust setting and paused state are durable across restart and encrypted route backups. To undo the move or trust change, pause and check and save the previous reachable server and verified CA bundle (or the previous system-store setting).

Changing the public name or protocol is outside this edit operation. If the gateway certificate is expired, replace it while paused before changing the destination. DNS and firewall settings are not modified.

### Change a paused gateway port

If another process occupies a saved port, choose **Keep paused** on the stopped service, or **Pause service** on an active one. Expand **Change gateway port**. Enter a free port between 1024 and 65535 (except 8787, the management port), such as 8444. Choose **Check and save gateway port** and confirm that the client address will change.

The gateway briefly binds a socket to the selected private address and port without listening or contacting the destination. It refuses ports reserved by other saved services, including stopped and paused ones. If the field or storage is invalid, the service stays paused and retains the previous port. Correct the field and retry. A successful save reserves the new port within pr0tect and releases the old one. Another process can still occupy the new port before resume.

The website name, destination, certificate, policy and rules are unchanged. A paused service stays paused across restart. Review isolated client routing and any firewall rules yourself, then choose **Resume service**. This checks the destination again and attempts to open the new saved port; a new conflict leaves the service paused. Send an allowed test request through the new port, then check that an expected policy violation is refused when blocking is selected. To reverse the change, pause and choose the prior port if it is free. No firewall or DNS changes occur automatically. Do not direct live client traffic to the preview.

## Replace a gateway certificate

1. Obtain a renewed PEM certificate chain and matching unencrypted key through your issuer. Keep each file under 20 KB. Use a trusted management session.
2. Expand **Replace certificate** on the correct service. Choose both files and confirm **Save certificate**. Check the name and expiry on the refreshed service card.
3. Use a fresh client connection to verify the certificate and test an allowed request. Confirm the policy and counters are intact. Existing TLS sessions can finish with the previous certificate.
4. If the listener failed to restore at startup, saving the replacement leaves it stopped. Resolve any port conflict and choose **Retry start**.

The gateway checks that newly uploaded files contain the correct separated PEM material, then checks the DNS name, validity dates and key pair before saving. A wrong key highlights the private-key file; correct the file and retry. The issuer renewal hook uses the same upload validation. Previously saved compatible identities still restore (old combined files are not silently rewritten); replace them with clean separated files during planned maintenance. A failed validation or database write leaves the prior identity in place. Verify client trust separately. To reverse a change, upload the previous valid pair from secure storage. The gateway does not retain a certificate history or contact an issuer for renewal.

## Automate renewed certificate delivery

A local issuer client can run the following deploy hook after it obtains a renewal. The gateway does not register an ACME account or contact a CA. No external issuer is required for manual replacement.

1. Open **Replace certificate** on the HTTPS listener and copy its route ID. Set `ROUTE_DIR` to the private service directory containing `routes.sqlite`. Use a matching build that has started once to create the renewal queue.
2. Run the hook as the service account in the matching Python environment. Provide regular PEM files with no symbolic links. Keep the key owner-only and the route directory private. The hook reads paths, never key material from command arguments.
3. Check the exit status. A zero exit means the pair was queued. Refresh the dashboard after one minute and verify the leaf certificate on a fresh TLS connection. If the listener was already stopped, review the reason and choose **Retry start** when ready.

```sh
python -m pr0tect.web_renew "$ROUTE_DIR" "$ROUTE_ID" "$CHAIN_FILE" "$KEY_FILE"
```

The pair must match the saved DNS name, be valid now and extend the previous expiry. A listener can have one pending delivery. The queue contains an unencrypted private key in private service storage. Route backups exclude pending deliveries. The gateway checks the queue before restoring listeners and once per minute while running. It applies the replacement and removes the queued pair in one transaction. Invalid deliveries leave the current identity intact. A manual replacement or route removal clears pending delivery. Renewal notices are local to the current process.

## Back up live HTTPS routes

Run the following from the matching source checkout with its Python environment as the account that owns the private test data. Set `KEY_FILE` to a new file in a private key store, `ARCHIVE` to a new backup filename on separate storage, `ROUTE_DIR` to the test directory containing `routes.sqlite` and `STAGING_DIR` to a new offline directory. Use local filesystems supporting hard links. Prepare parent directories with owner-only access.

```sh
# Once per backup key
python -m pr0tect.web_backup keygen "$KEY_FILE"

# Choose a new archive name for each snapshot
python -m pr0tect.web_backup save "$KEY_FILE" "$ARCHIVE" "$ROUTE_DIR"

# Rehearse recovery without activating any listener
python -m pr0tect.web_backup restore "$KEY_FILE" "$ARCHIVE" "$STAGING_DIR"
```

The read-only snapshot includes saved routes, intentional pause state, rule settings, issuer certificates and unencrypted gateway keys **inside the encrypted archive**. It excludes operators, MFA, session state, counters, lab policies and application binaries. Keep the AES-256-GCM key separately and retain it for the lifetime of the backups. Losing it prevents recovery. Do not upload either file to support channels.

Restore authenticates the archive, checks the settings and writes an inactive database under an owner-only directory. Existing destinations are refused. The restored database contains plaintext key material. Secure or dispose of the staging directory after testing. Verify the expected route count, certificate validity, server trust, ports and matching application revision on an isolated recovery VM before considering activation. Restoring an older archive can also restore old policy or revoked credentials. This command never starts a service or replaces an installation.

## Reproduce the checks

Run from the checkout with the pinned runtime dependencies. The browser test additionally uses Playwright and Chromium. Set CHROME_BIN if needed.

```sh
python -m unittest discover -s scripts -p test_web_services.py
PYTHONPATH=. python scripts/check_web_wizard.py Wizard.test_browser
```

Tests use separate loopback addresses and disposable certificates. The Chromium fixture pins a temporary dashboard key and uses the actual enrollment and session handlers. It checks password correction, a time-based code, the empty dashboard, narrow-screen layout, failed connection and correction, a port conflict at activation, zero initial counts, monitoring, indicator settings and match counts, blocking, paused-state recovery after a port conflict, and loss of contact with the server. Separate socket tests cover restoring a stopped listener without deleting it.

These are automated checks. Human review should confirm that a new administrator can distinguish the public name from the destination, choose the right certificate files and tell when a client has actually used the gateway. Private LAN routing, production trust and authenticator app scanning still need separate verification.

## Measure the live HTTPS listener

Use `PYTHONPATH=. python scripts/web_listener_smoke.py ListenerSmoke.test_listener` with the test dependencies on an isolated Linux runner. The listener, eight concurrent clients and echo server share an event loop and disposable state. The current test runs both with the basic indicator pack off and on, opening fresh TLS connections or using explicit keep-alive with 12 requests per client connection. After 96 warm-up requests per run, clients send 640 reads, 240 valid 8 KiB JSON requests and 80 invalid submissions. The test checks response status and body, origin call count, listener counters and upstream TLS connections (880 fresh or 80 reused per measured run). It prints only aggregate performance measurements.

Timings start before client connection setup and end after response validation. The rate includes client shutdown. Percentiles use nearest rank within each request type. The paired basic-pack comparison keeps the JSON field rule and method/size policies active in all cases. This short closed-loop sample is not a full inspection-off baseline and has no separate machines or sustained load. Do not use it for the 200-connection capacity decision.

### December 16 listener smoke

The [development candidate](https://github.com/agit8or1/pr0tect/commit/4c8ac63d6a8f2f40f6bbaf89c3e97f1b390c28b7) completed both modes on a shared Linux runner using synthetic certificates and eight clients. [Aggregate observations](web-listener-smoke-20261216.jsonl) contain only counts and timings.

| Mode | Verified responses | Requests/s | Upstream TLS connections | Read p95 / p99 ms | JSON p95 / p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fresh | 960 | 285.31 | 880 | 38.489 / 47.582 | 38.708 / 69.565 |
| Reuse | 960 | 1549.03 | 80 | 26.646 / 34.857 | 4.924 / 5.284 |

Each mode forwarded 880 requests and denied 80 before forwarding. Neither recorded unexpected errors or uninspected rule inputs. This short test exercised the live listener, with no load ceiling or inspection-off control established. It cannot satisfy the dedicated P6-05 capacity trial. Do not extrapolate either throughput value to customer workloads.

### December 17 paired indicator smoke

[Candidate v0.1.0-dev.3](https://github.com/agit8or1/pr0tect/commit/352a65c11c6be8840313b674a7d11a2c573a761d) completed four consecutive local runs with the basic pack disabled or enabled. All four retained the same existing method, size and JSON field rules. See [aggregate observations](web-listener-smoke-20261217.jsonl).

| Connection behavior | Basic pack | Verified responses | Requests/s | Read p95 / p99 ms | JSON p95 / p99 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| Fresh | Off | 960 | 198.44 | 57.437 / 66.784 | 56.241 / 84.259 |
| Fresh | On | 960 | 219.69 | 53.002 / 66.639 | 50.938 / 63.536 |
| Reuse | Off | 960 | 1189.13 | 34.417 / 50.487 | 5.895 / 7.621 |
| Reuse | On | 960 | 1101.33 | 29.231 / 38.158 | 9.441 / 10.911 |

Each run relayed 880 and denied 80, without unexpected responses or origin calls. The two enabled runs each examined 960 requests with zero indicator matches and zero unavailable bodies in this known workload. Separate socket fixtures check matching traffic, rejection before upstream contact and recovery. The runs are short, sequential and share resources; variation in fresh connection throughput does not establish an improvement from inspection. This is not a full inspection-off baseline or dedicated P6-05 result.


The [hosted run](https://github.com/agit8or1/pr0tect/actions/runs/50066557791) repeated the four cases, each with 960 verified responses. Fresh connections measured 365.88 requests/s with the pack off and 360.26 with it on. Reused connections measured 1804.52 and 1623.43 requests/s respectively. [Hosted aggregates](web-listener-hosted-20261217.jsonl) contain timings and counts only. All response integrity and inspection counters matched the expected synthetic workload. The shared-runner results indicate a possible overhead under connection reuse; longer paired trials on dedicated hardware are still required.


### December 18 pause and resume smoke

A [local synthetic two-listener fixture](../scripts/test_web_services.py) measured 0.573 ms for pause and 17.856 ms for resume, with 41 expected responses and zero errors on the other listener. The result is from a shared runner with loopback destinations, not a production outage guarantee or P6-05 capacity result. Separate checks exercise storage write refusal, closed active connections, port reservation, failed destination and port checks, certificate replacement while paused, persistence and encrypted offline recovery.

The [full local regression](TEST_READINESS.md#december-18-verification) repeated the two-listener fixture (pause 0.968 ms, resume 28.011 ms); the [hosted fixture](https://github.com/agit8or1/pr0tect/actions/runs/50308000130/job/155178671047) measured 1.022 ms and 10.807 ms. Both returned 41 expected responses and zero errors on the unaffected listener. The timings reflect the isolated fixture only, not latency at customer sites.


### December 19 destination health smoke

The [local five-listener test](../scripts/test_web_services.py) held four background probes pending with a fifth queued. Two real loopback client exchanges returned the expected allowed and denied results in 5.970 ms, without errors. Pausing the fifth listener cancelled its queued check without waiting for the other probes. A separate TLS fixture recovered from a refused destination connection without resetting counters or changing blocking mode. The local tests are not a target capacity measurement; they demonstrate independent client and probe paths and safe cancellation.

The full local suite repeated the five-listener smoke in 6.673 ms for the two client exchanges. The [hosted checks](https://github.com/agit8or1/pr0tect/actions/runs/50492433664/job/155797751809) repeated it in 6.551 ms, with four outstanding probes, the fifth cancelled, two correct responses and no errors in either run. The browser separately showed a failed automatic check, a manual retry while the destination was down, a responding destination after recovery and continued blocking. These are synthetic automated results; human usability review and dedicated capacity remain open.


### December 20 destination move verification

The [socket regression](../scripts/test_web_services.py) rejects an active-route edit, a staged software change, an unreachable port, an invalid address and a failed database write. It verifies the original saved settings are unchanged after each rejected operation, moves the paused route to a separate TLS origin, restarts with the route still paused, resumes with the same blocking mode and basic indicator pack, and forwards an allowed request to the replacement while blocking a policy violation. The explicit check contacts the replacement without opening the gateway listener. This is automated loopback evidence, not human usability or target environment approval.

[Hosted browser verification](https://github.com/agit8or1/pr0tect/actions/runs/50635221302/job/156242826804) additionally exercised a refused destination port, preserved both submitted fields, highlighted the port, corrected it, saved the destination and resumed explicitly. The existing path-specific rule and blocking mode remained effective. The local Chromium binary was unavailable; this hosted result is automated usability evidence only. Administrators still need to know the intended website DNS name, destination and TLS identity, and perform an actual client check after resume.

### Health path compatibility

A non-default destination health path is stored with its route, including paused or stopped routes, and retained in encrypted route backups. Default / leaves no additional setting in storage. Software selection and UI rollback now require the target package to declare `web-probe-path-v1` when a non-default path is saved. An older incompatible build cannot be selected through the UI. Keep the working build rather than changing a valid check to force a downgrade. Manual repair or rollback outside the UI still requires compatibility review and offline recovery rehearsal. Health checks are advisory only; they never change blocking mode or client routing.
