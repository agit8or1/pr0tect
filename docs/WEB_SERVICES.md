# Add an HTTPS service

This development build handles real HTTP/1.1 traffic over TLS. Use an isolated network with a test site while the [release hold](TEST_READINESS.md) remains in place. The authenticated systemd dashboard opens on **HTTPS services**. The foreground demo and exported report have no live setup controls.

1. Choose **Add service**. Enter the site's DNS name and the private IPv4 address of a separate web server. The DNS name is used for both TLS verification and the HTTP Host header. The gateway dials the supplied address directly.
2. Start with **Monitor only**. Choose **Read only** for GET and HEAD or **Forms** to also allow POST. A request outside that list or a body over 64 KiB counts as a match. **Block violations** rejects a match with HTTP 403 before contacting the server. These policies do not detect attack signatures. Lab rules, reports and emergency controls apply only to Atlas.
3. Verify the management connection before uploading the gateway's PEM chain and matching unencrypted private key. Use an isolated test identity. Under **Advanced**, change the server port (443) or private listener port (8443) or add a private issuer for server verification. Each listener needs its own port from 1024 to 65535, excluding management port 8787.
4. **Check connection** sends HEAD / without credentials and never follows redirects. Review the HTTP status. A login challenge or a redirect can mean TLS succeeded while the application still needs a separate functional test. The review expires in two minutes.
5. Review the addresses and policy, then start the listener. This saves the route and opens the selected port on the VM's private address. No DNS or firewall changes are made. Requests sent directly to the server bypass the gateway.
6. From an isolated client, send a normal request to the gateway using the configured hostname and port. Select **Refresh** and confirm the forwarded count increases. Test the site's normal workflows before switching modes. **Switch to monitoring** keeps forwarding. **Remove** ends active connections and deletes the saved route. Restore client routing first.

## Limits and recovery

Both modes reject unsupported protocol upgrades, malformed requests, oversized headers and requests above 1 MiB. Responses are buffered up to 4 MiB. The listener handles one request per TLS connection, with a 12-second exchange limit and up to 16 active exchanges per service. There are 16 service slots. Streaming, WebSockets, automatic certificate renewal and HTTP/2 are outside this wizard's scope.

Configuration and unencrypted TLS keys persist in the service account's private directory at /var/lib/pr0tect/web-services. Restrict access to the VM and its backups. Restart restores listeners and resets counters. Replace certificates by removing and adding a route again. Rolling back to a build without the wizard stops these listeners.

## Reproduce the checks

Run from the checkout with the pinned runtime dependencies. The browser test additionally uses Playwright and Chromium. Set CHROME_BIN if needed.

```sh
python -m unittest discover -s scripts -p test_web_services.py
PYTHONPATH=. python scripts/check_web_wizard.py Wizard.test_browser
```

Tests use separate loopback addresses and disposable certificates. The browser fixture substitutes an authenticated session. It checks the wizard independently of sign-in, private LAN routing and production certificate trust.
