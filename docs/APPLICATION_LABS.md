# Application compatibility

The ordinary suite runs without companion projects or external services. Native fixtures require a disposable Linux Docker host with permission to obtain public build dependencies. They run unprivileged with external networking disabled, no published ports, a read-only root, a temporary writable filesystem and no host volumes. Only opt-in tests start these fixtures.

## RDP

[The desktop fixture](../scripts/desktop/run.py) starts two separate virtual X displays. One serves a solid color through FreeRDP Shadow. A native FreeRDP client connects to the pr0tect TCP relay. The client-side fixture checks the initial color and a change. The gateway sees connection metadata only. A denied source must leave zero upstream sessions. The admitted session must disappear after a deliberate client interruption. The resulting signal and peer transport-close messages are expected. The temporary server certificate uses the container hostname. The client uses that name and first-use trust inside the disposable container.

The server uses a synthetic desktop without user authentication inside the isolated container. Never run the server on a real display or network. The relay reports authentication as unknown, including on a successful display test. No Windows logon, NLA, RD Gateway, UDP, desktop inspection, reconnect or long-session claim follows from the check.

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
