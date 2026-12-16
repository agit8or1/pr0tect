# Guided gateway setup · beta.14

## Find a task

Choose **Add service** under Protection. From the dashboard, Ctrl+K or Command+K searches services, settings and threat tools. Try “OpenAI”, “ruleset” or “routing”. Search shortcuts stay off while editing a service. The sidebar scrolls independently.

## Route a service

1. **Service** — Choose an existing tenant network and preset. Use a unique service ID. For a new customer, register the customer and a private network first. For a private RD Gateway pair, choose **Set up RD Gateway with optional UDP**. That opens a dedicated setup on the routing map. TCP reachability cannot verify Windows authentication or UDP.
2. **Route** — Enter the domain, local listener and external port. For example, a firewall can translate HTTPS port 443 to local port 8443. Select an exact path or a prefix for HTTPS. The server checks conflicts before activation.
3. **Backend** — Enter the private origin and its own port. Set its certificate name if different. Additional servers and probes are under **Health checks and additional servers**.
4. **Access** — Limit access to authorized sources. Configure TLS material where applicable. Use a trusted certificate before allowing clients. Saved drafts exclude certificate files. Use **Show all fields** to review advanced settings together.
5. **Review** — Inspect the diagram and test the origin. **Change settings** returns to the form with the selected files intact. **Enable reviewed service** opens the listener. Verify DNS, NAT and traffic separately. Configure service inspection policies in **Settings → Ruleset management**. See [service limits](LIVE_SERVICES.md).

## Increase OWASP coverage

Open **Settings → Ruleset management → Check & test latest rules**. The gateway checks the official release and stages it under the existing checksum, GPG and isolated worker checks. Review additions, removals, policy settings and test results before selecting **Approve and apply**. Review local exclusions and test normal application workflows on a private clone first. **Preview rollback** tests the previous configuration for a separate approval. Application upgrades preserve the installed ruleset.

Isolated Ubuntu checks used ModSecurity 3.0.12. Each count below comes from a default inbound worker manifest. Package IDs include setup. Attack counts include unique accepted SecRule IDs with attack tags. The previous dashboard included one tagged SecAction. The dashboard combines ready worker assignments for running HTTPS services, so a service using response inspection can change the total.

| CRS | Files loaded / installed | Accepted / parsed IDs | Attack signatures | PL1 / PL2 / PL3 / PL4 / unspecified | Distinct CVEs in loaded attack metadata |
|---|---:|---:|---:|---:|---:|
| Ubuntu 3.3.5-2 | 25 / 32 | 536 / 634 | 227 | 137 / 50 / 19 / 7 / 14 | 3 |
| Signed 4.31.0 | 18 / 27 | 468 / 637 | 292 | 159 / 84 / 34 / 9 / 6 | 3 |

The change adds 97 detection IDs and removes 32. Paranoia level, exclusions and transaction conditions determine enforcement. Exact active counts remain unknown. The separate signed 4.25.2 LTS trial failed native compilation on this VM. The working configuration remained in place. Check the version returned at preview time since upstream releases change.

**CVE Database** indexes vulnerabilities. **Service findings** matches inventory to advisories. A separate test database held 448,452 CVE records and 1,828 KEV entries at review. Many vulnerabilities require vendor updates. Only documented HTTP mitigations belong in virtual patches. **Build CVE check** supports a reviewed exact-path proposal.

## Suggest a rule

Open **Threat Intelligence → AI rule assistant**. On first setup enter an OpenAI key and choose **Connect & test**. Two requests test the generator and reviewer. Defaults use GPT-5.4 mini and GPT-5.4, reserve five cents per call and limit local reservations to one dollar each UTC month. Provider billing can differ. Enter optional rates under advanced settings to estimate token costs. An account must have access to both models. Existing configurations and local or Mistral options remain available.

Choose an HTTPS service and a signed mitigation. **Suggest rule** asks the models to narrow the template by method. **Propose without AI** works without a key. Review the proposal in **Approval Queue**. Manual review remains mandatory for AI suggestions. Scheduling starts off. Use **Connection, limits & schedule** to change it. **Settings → AI traffic reports** has a separate credential and purpose.

## Verification and remaining work

- Chromium exercised search, guided setup with private TLS, review and return with CA intact, draft restore, RD pairing, signed preview, model configuration, manual and AI proposals, and dashboard drill-downs. All four desktop sizes fit. Mobile scrolled vertically.
- Reproduce the optional signed browser check with `PR0TECT_TEST_SIGNED_CRS=1 python scripts/check_gateway_ops.py` in a disposable test checkout with Playwright. Run `python scripts/check_crs_release.py` for signature checks, tamper rejection, isolated activation, worker restart and rollback.
- Provider responses were controlled fixtures. Paid API access, native Windows sessions, public firewall routing and production capacity remain unverified.
- Follow the [upgrade and rollback guide](UPDATE_CHANNELS.md). This version adds no database migration. Retain the matching encrypted VM snapshot.

## Release checks on the development VM

On 16 December 2026 the full suite discovered 529 tests across three processes. 520 passed and nine optional checks skipped. These require provisioning media support, disposable Docker and hosted environments, or separate ESP-in-UDP, Nextcloud, OpenVPN, WireGuard, WordPress and native RDP labs. The separate disposable install, Chromium settings and operations checks and signed release regression passed. Desktop document sizes matched 1920 × 1080, 1600 × 900, 1366 × 768 and 1280 × 720. No system service or external firewall was changed.
