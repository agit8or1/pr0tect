# Managed gateway settings

See the [beta.20 menu guide](BETA20.md) for current tool locations. In older versions **Updates** is called **Software updates**.

> **Current development guide** · [Tenant roles, routing, deployment, rollback and open acceptance items](TENANT_GATEWAY.md).

> See [development preview and acceptance results](DEVELOPMENT_GATEWAY.md) for tenant networks, shared HTTPS, backend pools, private RD Gateway pairs and Threat Intelligence. The following notes describe the earlier release.

[WAF inventory, policy controls, dashboard evidence and open acceptance items](GATEWAY_ACCEPTANCE.md).

Open **Settings** on the private management dashboard. These controls apply to the standalone gateway in v0.1.0-beta.9. **Check GitHub** reads the published package on `main`. Commits on `development` do not appear there. Use an isolated VM, a trusted management certificate and disposable credentials during testing.

## Users and sessions

Create an administrator invitation using a unique lowercase name. Deliver the link privately. It opens once, expires in 15 minutes and is lost on restart. The recipient chooses a password and confirms an authenticator code. Cancel an unused invitation before issuing a replacement. The legacy Settings invitation grants platform privileges. Use Customers to invite a delegated administrator or read-only auditor in the development preview.

Disable or sign out another administrator to invalidate their sessions and pending invitations. You cannot disable yourself from the dashboard. Under **Admin access & MFA**, review source networks, local country mappings and session idle limits. Keep console access for recovery. Use **Audit history** to review account operations.

## Certificates and encryption

Each HTTPS service terminates client TLS for its configured public name, checks inbound HTTP requests, then connects to the private origin using a separate TLS connection. The gateway verifies the origin certificate against the configured DNS identity using system trust or a supplied CA bundle. A TLS relay terminates and re-encrypts without HTTP inspection. TCP pass-through does not terminate the connection.

Under **TLS certificates**, check the issuer, expiry, SHA-256 fingerprint and origin name. For manual rotation, upload the full PEM chain followed by its matching unencrypted key in the separate fields. The listener validates the name, dates and key. Test client trust and the origin separately. New connections use the replacement immediately. Keep the previous pair privately for rollback. Use [Certbot enrollment](PROTECTION.md#automatic-renewal-for-listener-certificates) for automatic renewal. The management certificate is separate.

## Rules and dashboard statistics

- **RCE signatures** lists installed inbound CRS rules tagged for remote code execution. Select the card to inspect IDs, descriptions and paranoia levels. The count includes higher levels that may be inactive. It does not establish coverage of any specific CVE.
- **CVE references** counts distinct identifiers in rule messages, tags and references. Multiple rules can name one CVE. Generic detections can apply to many vulnerabilities without naming them. This inventory does not establish patch status or guaranteed protection.
- **Signatures** supports search by CVE, source filename, description and ID. Filter by attack category within any group. PHP and Node.js injection are grouped separately from RCE.
- **New signatures** counts currently installed attack IDs added in the last seven days. The first startup establishes a baseline. The next gateway start compares the installed CRS IDs again. Changes to an existing ID do not count.
- **Created signatures** counts local creations in seven days, including subsequently deleted rules. The enabled count is current. Custom blocks count matched requests since process startup.
- Under **Custom rules**, choose an HTTPS listener, method and exact path. The gateway compares the decoded path without the query string. Enable the saved rule to deny matching requests before forwarding. Rules start disabled. Disable before deletion. Use **Service policies** for rate, method and source controls.

## Development response inspection

On the development branch, choose **Ruleset management → HTTPS policy**. Outbound threshold 0 preserves request-only behavior. Start at 4 in monitoring and review the two response checks before selecting blocking. When the gateway withholds a response, the request has already reached the origin. Do not automatically repeat a write. See [response behavior and finding reviews](GATEWAY_ACCEPTANCE.md#response-policies-and-review-decisions) for limits and the rollback procedure.

## AI and alerts

Both integrations start off. The AI tab takes an OpenAI API key and model. **Analyze traffic now** sends the sum of 24 hourly buckets for forwarded, blocked, WAF and error counts. This manual action may incur charges. Review the returned advice independently. It cannot edit policies.

For alerting use a public HTTPS webhook on port 443 with IPv4 connectivity. Configure the blocked decision threshold per rolling minute and cooldown in minutes. **Send test event** sends a JSON object with event `pr0tect.test`. Automatic alerts carry event `pr0tect.blocks`, seconds and count. The delivery state shows the most recent automatic attempt. Delivery is best effort without a retry queue.

The gateway stores secrets in the service-only file `listeners/settings.v1`. Values are plaintext on disk. Protect VM snapshots and encrypted backups accordingly. To remove a credential, set the integration to Off, check the removal option and save. Listener-only transfers omit these settings and custom rules. Recreate and verify the rules before enabling migrated listeners.

## Updates

Use **Updates** to review the selected revision, source branch and activation history. See the [installation guide](TEST_INSTALL.md) for upgrades and recovery. Use **Firewall & setup** for network guidance. This release does not change firewall rules automatically.

Select the version at the bottom of the menu to open Software updates. **Check GitHub** shows progress, the result and a local timestamp. An available update needs confirmation before installation.
