# Read only findings API

A small HTTP API for reading detection rules, findings, and events without opening the AWS console. Every request must be signed with AWS credentials.

## Status

**Deployed and verified on October 29, 2026.**

- Unsigned requests to every route return **403**.
- Signed requests from a member of `cloud-detection-api-readers` return **200** on `/detections`, `/findings`, and `/events`.
- `/findings` for October 22 to 29 returned the real `iam_managed_policy_attached` finding from the controlled IAM test.

The API is now deployed by CI with the rest of the delivery modules (see [CICD.md](CICD.md)), and its state is stored in S3 (see [STATE.md](STATE.md)).

## How a request works

1. The caller signs a GET request with AWS Signature Version 4.
2. API Gateway checks the signature on every route and throttles to 2 requests per second, with bursts of 5.
3. A Python Lambda checks every parameter against a strict pattern and rejects anything unknown.
4. It picks a fixed SQL template and table from an allowlist and passes all values as Athena parameters.
5. Athena runs the query in `cloud-detection-queries`, with the 10 MiB scan limit and encrypted results.
6. The Lambda returns JSON, or cancels the query and returns 504 after 20 seconds.

## Endpoints

| Route | Purpose | Required parameters |
| --- | --- | --- |
| `GET /detections` | Detection rules with their MITRE ATT&CK mapping | None |
| `GET /findings` | Rule hits, newest first | `start`, `end`, `region` |
| `GET /events` | Search events by `principal`, `source_ip`, `event_name`, or `outcome` | `start`, `end`, `region` |

Both query routes also accept `dataset` (`automated` by default, `live`, or `synthetic`) and `limit` (1 to 100, default 50). Dates are UTC and inclusive, up to 31 days. The full contract is in [openapi.yaml](openapi.yaml).

## Security choices

- **No SQL built from input.** Table names come from a fixed list and values are passed as parameters. Patterns also reject quotes, semicolons, and comment markers, and the tests send common injection strings to every filter.
- **No anonymous access.** Every route requires IAM authorization.
- **Read only.** The Lambda can run queries in one workgroup and read three tables. It cannot write to Glue, change IAM, or delete anything.
- **No leaked internals.** Query errors go to CloudWatch Logs, not the response.
- **Short lived logs.** Lambda and access logs are kept for three days.

## IAM setup

- Group `cloud-detection-deployers`, with `AWSCloudShellFullAccess` and the `CloudDetectionApiDeploy` policy from [api-policy.json.tftpl](../infra/access/api-policy.json.tftpl).
- Group `cloud-detection-api-readers`, allowed only to call the three routes.
- Root was used once, only to create the deployer group and attach its policies.
- My admin user already has `IAMFullAccess`, so it could grant itself more access. I accepted that for a one person lab. Both groups and the policy are removed at teardown.

## Call it

```powershell
.\.venv\Scripts\python.exe scripts\call_api.py --endpoint <api_endpoint> --path /findings --param start=2026-10-20 --param end=2026-10-28 --param region=us-east-1
```

## Lesson

The first deploy stopped because `apigateway:TagResource` was denied. IAM Access Analyzer had flagged that action as invalid, so I had removed it, but API Gateway needs it. After I added it back, the same plan applied cleanly.

## Limits

- Athena takes a few seconds per query, so responses are not instant.
- Queries cover only the region given. Global services such as IAM and sign in log to `us-east-1`.
- There is no browser front end, so CORS is not configured.

## Cost

API Gateway, Lambda, and Athena charge per request or per data scanned. With throttling and the scan limit, portfolio testing costs a few cents at most.
