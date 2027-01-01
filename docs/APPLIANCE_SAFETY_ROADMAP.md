# pr0tect OS — hardening and failsafe recovery

Owner-requested January 1, 2027. **Planned; not verified.** These appliance-level
release gates are separate from the service gateway's 103-item acceptance
inventory. Application rollback is not evidence of OS boot or network recovery.
The appliance implementation and target VM evidence must be reviewed separately
before RC qualification. All testing uses disposable systems and synthetic traffic.

## OS-S01 — OS hardening

- Maintain a minimal, reproducible OS image, package inventory and SBOM; remove
  unused services, build-time tools and default credentials. Track upstream
  security fixes and document the patch lifecycle and hardening baseline.
- Enforce least privilege for services, isolate management from forwarding,
  restrict privileged helpers, protect keys and secrets at rest and redact logs.
  Require authenticated management, retain console recovery, deny WAN management
  and unsolicited inbound access by default; show effective settings in the UI.
- Apply supported kernel and service hardening by default with compatibility
  testing; preserve essential forwarding, DNS, DHCP, VPN and management functions.
  Record exceptions with rationale, expiry and review.
- Preserve update signature verification and fail closed on invalid or
  untrusted updates. Unsigned development ISO distribution with published
  SHA256SUMS is not an exemption from runtime update verification.

**Acceptance:** clean installation, automated baseline and exposed-service checks,
privilege and credential isolation tests, dependency review, negative update
tests and target VM/regression evidence. No unresolved critical hardening issue.

## OS-S02 — Failsafe boot and OS updates

- Retain a verified last-known-good bootable image and compatible persistent
  configuration, preferably with A/B slots or equivalent transactional layout.
  Stage and verify a new image before changing the boot selection.
- Boot the candidate as a bounded trial; require a health check covering root
  filesystem, configuration integrity, management and required network services.
  A watchdog/boot-attempt limit and persistent metadata must recover even if
  userspace never starts. Power loss must not leave both images unbootable.
- Fall back automatically to the last-known-good boot and configuration on trial
  failure; offer a documented console recovery selection and clear UI/console
  status, failure cause and retry path. Never enable WAN access or bypass update
  trust to recover. Retain the previous compatible configuration before migration.
- Do not commit a candidate solely because the kernel reached login. Preserve
  settings, credentials, audit records and policy; failed updates must not
  silently weaken protection.

**Acceptance:** repeat isolated BIOS and UEFI install, update and reboot tests;
inject corrupt image, boot timeout, failed service/readiness, interrupted write,
power loss and failed configuration migration. Verify bounded recovery to the
previous OS and policy, usable management, and an auditable outcome. Run
successful progression and rollback across supported appliance builds.

## OS-S03 — Failsafe configuration changes

- Offer a reviewable diff and impact warning for interfaces, VLANs, addresses,
  routing, NAT, firewall policies, VPN, DNS and management settings; validate
  syntax, conflicts, references and management reachability before applying.
- Save the last-known-good configuration securely and serialize concurrent
  changes. Apply connectivity-risking changes as a timed trial with a visible
  countdown, authenticated confirmation via the intended management path, and
  an explicit revert action. Reject all stale or replayed
  requests; a failed or disconnected browser must not commit the change.
- Roll back automatically after expiry, failed health check, crash or reboot.
  Recovery must be possible from the local console without resetting secrets or
  disabling firewall enforcement. Treat unknown reachability as unknown, not
  successful; preserve nonsecret edits for correction and show actionable errors.
- Journal every trial, confirmation and reversal; keep versioned backups with
  protected secret handling. Keep restore and import under the same safeguards.

**Acceptance:** on a disposable VM and separate synthetic management client,
exercise invalid rules, a management-lockout change, wrong VLAN/gateway/address,
VPN/routing regressions, concurrent updates, lost browser session, restart,
power interruption and a valid confirmation. Verify automatic restoration of
the prior policy and management reachability, no unauthorized forwarding,
preserved configuration and audit evidence.

## RC gate and evidence

All three requirements must have implementation, automated positive and negative
tests, reproducible target appliance evidence (including real reboot and power
interruption), and independent review. No lab result or checklist item alone
establishes production readiness. Publish exact build and test scope, including
unsupported platforms and remaining blockers. Installation remains on hold
until the applicable release gates are met and the owner explicitly authorizes it.
