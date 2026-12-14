# Application compatibility

The ordinary suite runs without companion projects or external services. Native fixtures require a disposable Linux Docker host with permission to obtain public build dependencies. They run unprivileged with external networking disabled, no published ports, a read-only root, a temporary writable filesystem and no host volumes. Only opt-in tests start these fixtures.

## RDP

[The desktop fixture](../scripts/desktop/run.py) starts two separate virtual X displays. One serves a solid color through FreeRDP Shadow. A native FreeRDP client connects to the pr0tect TCP relay. The client-side fixture checks the initial color and twelve changes at five-second intervals. It stops the first client, waits for relay cleanup and launches a fresh client. A previously unseen green frame and a subsequent blue frame verify fresh delivery. The gateway sees connection metadata only. A denied source must leave zero upstream sessions. The admitted session must disappear after a deliberate client interruption. The resulting signal and peer transport-close messages are expected. The temporary server certificate uses the container hostname. The client uses that name and first-use trust inside the disposable container.

The server uses a synthetic desktop without user authentication inside the isolated container. Never run the server on a real display or network. The relay reports authentication as unknown, including on a successful display test. No Windows logon, NLA, RD Gateway, UDP, desktop inspection, existing session resumption or extended duration claim follows from the check.

## WordPress

[The web fixture](../scripts/wordpress/run.py) uses a fresh WordPress 6.8.3 installation, socket-only MariaDB, PHP on loopback, a TLS origin adapter and pr0tect in monitor mode. It checks anonymous write denial, cookie-based sign-in, an authenticated REST nonce, creating and editing a draft, reading it back, uploading a small text attachment and confirming the bytes. No plugins are enabled. All third-party plugins, custom themes, multisite, browser editor rendering and larger media workflows remain untested. This pinned application is for isolated compatibility testing only.

Run either fixture from the repository root.

```sh
PR0TECT_NATIVE_LAB=rdp python -m unittest discover -s scripts -p test_00_native.py
PR0TECT_NATIVE_LAB=wordpress python -m unittest discover -s scripts -p test_00_native.py
```

## WebDAV transport

The [HTTPS test](../scripts/test_webdav.py) uses a synthetic echo origin. It sent PROPFIND, MKCOL, PUT and MOVE. The monitor recognizes these methods and PROPPATCH, COPY, LOCK, UNLOCK and REPORT without extending the rule promotion format. PHP path components are literal. A configured path does not cover descendants. Avoid putting real user names or private file names into configured routes because configured route labels appear in audit events.

The test confirmed byte preservation at 64 KiB, 64 KiB plus one byte and 1 MiB. The default inspection budget is 64 KiB per request. A larger segment passed with an inspection gap. A declared length over 1 MiB returned HTTP 413. pr0tect does not reconstruct files from independent segments. The fixture does not establish Nextcloud browser login, chunk assembly, sharing, destination rewriting or sync-client compatibility.

## Recorded runs

The [December 14 Linux checks](https://github.com/agit8or1/pr0tect/actions/runs/49367631462) passed both fixtures. WordPress used zero plugins. FreeRDP showed the two colors, refused one peer and admitted one. That initial client reported a certificate name mismatch with the container hostname. The follow-up uses that hostname for the TLS name check while the socket stays on loopback. No external trust or deployment is implied.

## Nextcloud

Run the isolated fixture with a disposable Docker worker. No real account, DNS entry, certificate or desktop sync configuration is required. The build uses Nextcloud 31, PHP, SQLite, Chromium and the native Linux command-line sync client. The tests use one temporary identity. Browser and sync client use the lab issuer only inside the container.

```sh
PR0TECT_NATIVE_LAB=nextcloud python -m unittest discover -s scripts -p test_00_native.py
```

The [application test](../scripts/nextcloud/run.py) asks Nextcloud to assemble a 70,000-byte segment and a 32,768-byte segment. It compares the downloaded file with the original 102,768 bytes. The larger segment exceeds the default inspection budget. The gateway cannot inspect the reconstructed file. Nextcloud receives the upload and performs assembly itself.

The fixture requests a public link within the disconnected container, reads back the file association, removes the link and checks that its identifier returns HTTP 404. The server reported a permission mask of 17 for the request with mask 1. The test rejects write, create and delete bits. It does not certify public link access controls or test access from the Internet. The sync test verifies both a locally created file at the server and a server-created file on the client. Other desktop releases, mobile apps, third-party extensions and real file libraries remain unverified.

### Nextcloud results

The [December 14 Nextcloud 31.0.14 run](https://github.com/agit8or1/pr0tect/actions/runs/49380445814) verified file assembly, share creation and revocation, two-way sync and browser sign-in over HTTP/1.1. A fixture-only endpoint asks Nextcloud for the current session user and returns a boolean. It reported no signed-in user before Chromium submitted the form and confirmed the lab account after navigation to the dashboard. The endpoint cannot set an identity. It is excluded from the pr0tect application package.

Reproduction requires a private writable PHP session directory, compressed browser JavaScript and the disposable lab root in both client trust stores. The root filesystem stays read-only. The temporary session directory, trust, database, share, sync files and keys disappear with the container. The checks do not require disabling certificate validation.

## Exchange web monitor

The [example policy](../examples/exchange-monitor.json) covers selected literal paths for OWA, Autodiscover and ActiveSync. Use it only against a disposable test origin. It flags unexpected methods, media types and sizes in monitor mode. An exact path match says nothing about the contents of XML or binary sync messages. Unlisted paths, including other capitalization, remain outside the profile.

Run `PYTHONPATH=.:scripts python3 -m unittest test_exchange_web` from the checkout. The loopback TLS origin echoes fictional payloads. Tests compare forwarded bytes, monitor matches, inspection gaps and omission of private values from request metadata. No SMTP, opaque protocol, account authentication, mailbox sync or Exchange version is verified.

For each native server build, use a disposable mailbox and record the build and client versions. Compare direct and monitored sign-in, message readback and sign-out, Autodiscover settings, and an initial sync followed by a change and incremental sync. Keep only outcomes and timings. Leave failed or untested workflows uncovered.
