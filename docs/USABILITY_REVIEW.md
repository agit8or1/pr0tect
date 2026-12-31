# First-time administrator usability rehearsal

**Unperformed.** This is an observation plan for a human reviewer, not independent findings, lab evidence or installation approval. Automated browser and socket fixtures have passed selected workflows; they do not show that an unfamiliar administrator understands what the controls mean.

## Prepare the isolated session

Use a disposable, non-production synthetic environment authorized for review. The [browser fixture](../scripts/check_web_wizard.py) and [socket fixture](../scripts/test_web_services.py) describe the loopback topology and known success/failure scenarios. Use only fictional site names, temporary private credentials, disposable certificates and test client requests. Keep listeners and destinations inside the lab; do not alter real DNS, network policy, services, accounts or live traffic.

A facilitator prepares the private setup link, synthetic destination and a browser that trusts the disposable management identity. Give the participant a browser, the intended synthetic website name, its destination details and the separate fictitious certificate/key/CA files. Provide an isolated test client action; hold back step-by-step UI instructions. A participant should not need the shell or a manual for ordinary setup after receiving the private link. The facilitator, not the participant, may set up the test harness and must clean it up afterward.

Record the exact source/package revision and test date. Do not record or publish setup links, credentials, OTPs, private keys or real addresses. Keep raw observations private and publish only redacted findings if authorized.

## Observe, do not coach

Read each goal aloud; do not tell the participant where to click or how to interpret results. Ask them to explain their interpretation before proceeding. A corrected error is not a failure when the UI clearly directs the correction and retains the other entries. If the facilitator must intervene, record the point and what instruction was needed. Use the existing fixture's expected behavior for scoring, not as a participant script.

| Goal | Expected understanding and behavior |
| --- | --- |
| Set up and reach the dashboard | Create the account, correct a deliberately mismatched confirmation, complete MFA and sign in. Identify the next action and explain why there are zero connected services. Example and decoy data are not live traffic. |
| Add a website to monitor | Distinguish public website name, destination address and gateway port. Select the intended certificate chain, matching key and optional public CA bundle. Find advanced options only when needed; explain that the recommended monitoring mode records rather than denies policy violations. |
| Recover from a failed connection preflight | Start with an unavailable destination port. Identify the field or step, correct it and retry without re-entering unrelated nonsecret details. For a site with a failing root, use its known safe HEAD health path. Correct an invalid test path without treating the health path as the client routing URL. |
| Review and start monitoring | Explain destination check versus client access, the bind-only port check, why DNS/firewall changes have not been made, and what will happen after Start monitoring. Cancel or edit the review then successfully re-check and apply. If the start response is lost, identify the read-only Check saved services action without assuming the start failed or submitting it again. |
| Verify whether anyone is reaching the service | Before test traffic, identify the no-client-requests or unknown state instead of claiming coverage. Trigger the isolated permitted client request and verify that the live count grows. Explain why the background destination checks do not count as client traffic. |
| Test blocking and recover | Use the lab's known policy violation; first observe it in monitoring, then explicitly choose blocking and identify the refusal. Pause, attempt a deliberately invalid destination correction, fix and save while still paused. Choose whether to resume with saved blocking or explicitly resume in monitoring, explain the effect, and verify client traffic after resume. |
| Handle an outage or stale evidence | With the synthetic destination unavailable, distinguish a failed or stale check from known client delivery, and explain that the configured block/monitor mode has not changed. Identify a safe retry or recovery action without enabling unverified traffic. |

## Record the outcome

For every goal record: **completed unaided / completed after facilitator intervention / not completed / not exercised**, the misleading or clear UI label, the participant's explanation, and the first correction or intervention. For any unexercised goal state why. Include accessibility or mobile-layout issues observed. Do not award a pass for a hidden, skipped or simulated outcome that the participant did not actually see.

Specific questions still needing independent observations: Can a new administrator find the correct PEM material without confusing client-facing identity and destination trust? Can they distinguish an advisory HEAD result from client reachability? Do they understand that resuming in monitoring reduces enforcement? Can they identify when counting and blocking are unknown or inactive?

This plan neither replaces the [release security review](RELEASE_REVIEW.md) nor clears the [strict readiness gate](TEST_READINESS.md). No results are recorded here.
