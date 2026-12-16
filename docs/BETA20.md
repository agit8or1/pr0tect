# Beta.20 administrator guide

The desktop sidebar and mobile drawer have the same 12 destinations. Choose a destination once, then use the row above the page heading. The selected sidebar item stays highlighted. On a phone, open the menu at the top left. To go straight to a tool, press **Ctrl+K** on the dashboard or open search from the header and type part of its name.

| Task | Open | Choose |
| --- | --- | --- |
| Investigate blocked traffic | Traffic | Traffic log or Summary |
| Add a site or manage TLS | Services | Add service or Certificates |
| Check NAT mappings | Routing | Firewall setup |
| Change inspection | Rules | WAF & policies, Signatures, Rulesets, Custom rules, Managed rules, Uploads or IP reputation |
| Check for gaps | Coverage | Service inventory, Attack categories or Known exploits |
| Update threat data | Threat feeds | Set up sync, Schedules, Changes or Update history |
| Look up an advisory | Threat feeds | CVE database or Threat library |
| Prepare or test a rule | AI & approvals | AI assistant, Build CVE check, Test rules or Approvals |
| Manage access and notifications | Settings | Users & sessions, Admin security, AI reports, Notifications, Audit history or VM sizing |
| Check the software version | Updates | Check GitHub |

Dashboard, Alerts and Customers open directly. **AI reports** configures traffic reporting. Configure the rule models separately in **AI & approvals**.

## Prepare a service check

1. Check feed freshness and inventory first. Open **AI & approvals → AI assistant**. Enter a vendor, product or CVE in **Search inventory**. This filters synchronized service findings locally. Missing inventory or stale sources can leave relevant issues out.
2. Open **Build CVE check**. Prefer a reviewed mitigation. When none is available, use documented, exact paths for one service and method. Check that legitimate users can tolerate any restriction. A path restriction can affect every request matching that path and method.
3. For optional AI assistance, configure two different models and test the provider. Select **Draft with AI**, classify each candidate by purpose and normal use, and submit. The models receive a CVE, method and numbered classifications. The gateway keeps actual routes and customer traffic private. Shared paths cannot be selected. Invalid output or disagreement stops the proposal. Use the manual workflow if the provider is unavailable.
4. Review the selected paths, higher risk estimate, benign controls and isolated results in **Approvals**. A model risk label is an estimate. Verify against legitimate application behavior before approving. Keep monitoring during review. Roll back a deployed change in the same queue if it interferes with legitimate traffic.

There is no new database migration from beta.19. For earlier builds read [the feed migration guide](BETA19.md). Back up the entire private VM before upgrading. Verify the application revision in [the update guide](UPDATE_CHANNELS.md). Restore the matching snapshot if a software downgrade would leave incompatible state.

## Verification on an isolated VM

[Screenshot at 1280 × 720](gateway-evidence/beta20/dashboard-1280x720.png) · [1366 × 768](gateway-evidence/beta20/dashboard-1366x768.png) · [1600 × 900](gateway-evidence/beta20/dashboard-1600x900.png) · [1920 × 1080](gateway-evidence/beta20/dashboard-1920x1080.png) · [Phone drawer](gateway-evidence/beta20/mobile-menu.png)

Playwright checked the managed dashboard, sidebar fit, mobile drawer, signature navigation, settings, search, [inventory research](gateway-evidence/beta20/research.png) and [draft controls](gateway-evidence/beta20/draft.png). Screenshots show isolated test data. The fixture loaded 536 IDs including setup, 528 conditional rules and 227 attack-tagged rules. These counts describe different subsets of the same worker inventory.

An offline llama.cpp run used Qwen2.5 Instruct 0.5B and 1.5B with a synchronized Jenkins CVE-2024-23897 record and two synthetic route candidates. An early unconstrained answer failed validation. With local structured decoding both models selected only the eligible route. The proposal remained pending after 10 controls on ModSecurity 3.0.12 and CRS 3.3.5-2. The complete smoke test took 42.4 seconds. This measures one lab run and does not establish exploit coverage or production throughput.

The release adds no new OWASP rules. It does not provide arbitrary web research, autonomous signature deployment or a signature for every CVE. No external paid provider, production upgrade or customer traffic was used for this experiment.

Regression results on December 16, 2026 — 548 unique tests across three groups, 539 passed after rerun and nine skipped. The link check initially ran before this guide existed and passed after the guide and images were added. Skips covered optional provisioning, Docker, hosted service installation and six opt-in native labs. The two Playwright scripts ran separately. The isolated approval test confirmed that a denied request left the origin receipt count unchanged, an unrelated route still returned 200 and monitor mode restored forwarding. The observation window was advanced in the test. No live gateway was restarted.
