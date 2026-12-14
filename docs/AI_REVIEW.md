# Optional provider review

The default is local. Reviews are advisory. They cannot change a signed assessment, publish a rule, lift a local hold or enable enforcement. The optional HTTPS endpoint must support a fixed maximum price per call and the narrow response format below. No commercial provider is configured or bundled.

## Administrator workflow

In an administrator session, select one provider for the entire workspace. The service argument identifies where to record the policy audit. The example uses a fictional endpoint, three cents per attempt, a 30-cent monthly ceiling and a 1,024-byte monthly request-body ceiling.

```text
ai-policy portal lab --origin https://review.example.test --price-cents 3 --monthly-cents 30 --monthly-bytes 1024
ai-review portal ASSESSMENT_ID
```

Review the preview, including the precise outgoing fields, destination, price and remaining headroom. The optional form `ai-review portal ASSESSMENT_ID --approve PREVIEW_DIGEST` makes one HTTPS request. To disable future requests use `ai-policy portal local`. Disabling or switching providers invalidates existing approvals and does not replenish the monthly allowance. A request already dispatched cannot be recalled.

Only five yes/no indicators leave the workspace in the JSON body. They describe quarantine, objections, missed tests, untested cases and false positives. The destination can observe connection metadata such as source IP and time. No tenant, route, hostname under review, advisory text, credentials, event content or rule body is sent.

## Limits and fallback

The [review client](../pr0tect/advisory_ai.py) posts to /v1/review over verified HTTPS on port 443. It accepts an HTTP 200 application/json response containing exactly `{"advice":"hold"}` or `{"advice":"review"}`. It does not follow redirects, retry, use tools or interpret prose. Disabled service, exceeded limits, transport errors and unsupported responses retain the local decision. Bad approvals are rejected.

The workspace reserves the configured fixed price and payload size in SQLite before sending. Accounting uses UTC calendar months and spans all services and providers in that workspace. Ambiguous attempts are charged to the allowance. The byte limit excludes protocol overhead. The spending limit depends on the provider honoring the configured maximum, and cannot constrain an unrelated account, a separately restored database or actual variable-price billing. Enforce independent provider limits before any paid trial. Reconcile usage after restoring backups.

## Linux acceptance

On December 14 the [tests](../scripts/test_advisory_ai.py) exercised a temporary HTTPS server, redacted input, redirect refusal, one-use approvals, provider switching, two independent workspace budgets, a simulated timeout and an attempted change to a quarantined decision. No live hosted model, paid request or customer data participated. External model quality and vendor billing remain unverified.
