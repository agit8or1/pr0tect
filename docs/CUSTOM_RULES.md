# Custom rules and JSON request validation

[Gateway](GATEWAY.md) · [Traffic controls](TRAFFIC.md) · [Automated checks](../scripts/test_custom.py)

A service owner can define what a normal API request should look like, inspect the results on synthetic examples and save a monitor policy. A match creates a finding. Forwarding continues unless an administrator separately approves a [traffic pause](TRAFFIC.md#responding-to-an-alert).

## What each rule matches

Every rule selects one HTTP method and one configured literal route. Paths are case sensitive. The query string plays no part in matching. A service can have 64 distinct rules. The [evaluator](../pr0tect/custom.py) indexes the rules by endpoint when the monitor starts.

| Rule | Match condition |
| --- | --- |
| Method and route | Every request for that pair, including legitimate traffic. |
| Content type | A single matching media type, ignoring case and parameters. |
| Body size | The measured size is strictly greater than the configured limit of 0 to 1,048,575 bytes. The gateway uses the larger of the wire size and bounded gzip measurement. An incomplete measurement can still prove a limit was exceeded. |
| JSON field validation | An invalid JSON object, missing required field, wrong field type, forbidden extra field, or a missing, repeated or different media type. |

The optional `custom_rules` list belongs to a version 1 monitor policy. The following definition expects a string named `state` on `POST /publish` and permits extra fields.

```json
{
  "method": "POST",
  "route": "/publish",
  "kind": "json",
  "schema": {
    "type": "object",
    "properties": {"state": {"type": "string"}},
    "required": ["state"],
    "additionalProperties": true
  }
}
```

A method and route can have one JSON contract with up to 16 named fields. Supported types are string, integer, number, boolean, object, array and null. Object and array checks cover the outer type only. The accepted subset excludes nested schemas, references and OpenAPI imports. A field name begins with an ASCII letter or underscore, followed by up to 47 letters, digits, underscores or hyphens.

The contract expects `application/json` with a UTF-8 body. Duplicate keys, integers longer than 128 characters, non-finite numbers and input beyond the parser's nesting limit fail validation. A Boolean cannot satisfy a numeric field. The gateway skips JSON inspection on encoded bodies, missing body bytes or bodies above 64 KiB. These requests receive an inspection gap and cannot trigger a JSON match from the skipped check. Other checks can still match. A signature pause cannot guarantee coverage of skipped requests.

## Review and response

The local lab dashboard lets the operator add, replace or remove one rule at a time. Preview shows examples built from the definition and the before-and-after results of fixed cases. It sends no requests upstream. A single-use review expires after 90 seconds. A new review, a different run or a policy change invalidates the prior review. The dashboard prevents edits while testing or while a pause or trigger is active. Saving creates a new revision. Changing the three built-in settings preserves custom rules.

Each `USR-` identifier derives from a normalized rule definition. Changing the endpoint, threshold or schema changes the identifier. The traffic controls show the endpoint and rule description before approval. A signature pause affects requests matching that specific rule. A method-and-route pause can also stop valid requests on the same route. The [optional repeat trigger](TRAFFIC.md#optional-repeat-detection) is off by default.

The editor belongs to the disposable lab dashboard. The persistent gateway reads saved policy definitions when it starts. Its separate local response console handles pauses. The disconnected dashboard report cannot change policy or operate the gateway.

## Offline request trace

The administrator-only `policy-trace` operation evaluates a local synthetic sample against a selected policy revision. The sample can contain a method, configured route, optional lowercase content type and optional text body. The sample file is limited to 128 KiB. The [simulator](../pr0tect/trace.py) reports match IDs, individual custom rule results and gaps. It skips live source and rate decisions and does not predict active emergency controls. It sends no traffic and writes no request event.

Policy definitions include configured field names. Keep sensitive values out of configuration and sample files. Request events and trace results omit body values, raw headers and query strings. The dashboard still displays configured rules and their field names.

## Lab verification

On December 13, 2026, the Linux lab exercised the following cases using synthetic data and loopback TLS.

| Test | Result |
| --- | --- |
| Dashboard review at desktop and 390-pixel widths | Previewed and saved a contract, reviewed an alert, paused and resumed the signature, then changed and removed the rule. |
| Monitor only | Valid, missing-field and wrong-type requests reached the origin. The last two raised the JSON finding. |
| Confirmed pause | Missing field returned HTTP 503. Valid JSON on the same route and a separate route returned 200. The missing-field case returned 200 after release. |
| Shared trigger | Two Linux workers counted further matches across HTTP/1.1 and an existing HTTP/2 session. The third repeat returned 503. Intervening valid traffic did not count. Valid JSON continued to return 200 after activation. |
| Offline trace and review | An earlier policy had no match, the new revision reported the custom rule and the event history stayed unchanged. Cross-origin, expired, stale and replayed approvals failed. |

## 40-worker verification

The [optional Linux exercise](../scripts/worker_contract_lab.py) repeated the response test across 40 worker processes with one HTTP/2 connection per worker. The host exposed nine CPUs. This measures consistency during a policy response. Throughput and dedicated VM sizing remain unverified.

| Step | HTTP 200 | HTTP 503 |
| --- | ---: | ---: |
| Missing field in monitor mode, one request per worker | 40 | 0 |
| Arm one matching signature and repeat twice on separate workers | 2 | 0 |
| Valid requests while armed | 40 | 0 |
| Third repeat on another worker | 0 | 1 |
| Wrong field type during the pause, one request per worker | 0 | 40 |
| Valid requests to the same endpoint during the pause | 40 | 0 |
| Missing field after release | 40 | 0 |
| **Total** | **162** | **41** |

A refusal ends the HTTP/2 session. The client reconnected after each 503 and verified one active connection per worker before continuing. Both runs committed all 203 request records with no inspection gaps, connection rejections, write errors, interruptions or worker restarts.

[Review scope](RELEASE_REVIEW.md) still requires independent assessment. These tests provide no production approval.
