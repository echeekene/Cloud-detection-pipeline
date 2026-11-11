# Testing and results

What was actually checked, and what happened. A feature is only listed as working after it was verified in AWS or Splunk, not just in a test.

## Automated tests

**121 automated tests**: 90 Python unit tests and 31 Terraform mock tests. Both suites run on every pull request and push through GitHub Actions. Mock tests check the planned settings without contacting AWS, so every module was also checked live.

The first Terraform run in GitHub failed because the provider lock file only had a Windows hash. Adding the Linux hash fixed it, and each lock file now covers both platforms.

## Log foundation

| Check | Result |
| --- | --- |
| Terraform apply | 8 added, 0 changed, 0 destroyed |
| Plan after deploy | No changes |
| Public access block (all four settings) | On |
| Encryption on bucket and delivered logs | AES256 |
| Versioning | On |
| Object ownership | Bucket owner enforced |
| HTTPS only policy and scoped CloudTrail delivery | Verified on the live policy |
| Log expiry | 30 days |
| Trail logging, multi region, global services | On |
| Delivered logs | 3 gzip files, 26 records |
| My test action found in the logs | Yes, `GetBucketVersioning` |
| Delivery errors | None |

Evidence: [foundation summary](evidence/foundation-verification.json). Details: [FOUNDATION_REVIEW.md](FOUNDATION_REVIEW.md).

## Cleaning the data

- 3 real CloudTrail files gave 26 accepted records, 0 rejected, in 1 partition, and SQL read back all 26.
- The no MFA rule found 1 event in the 3 synthetic events, matching the Python rule, and 0 in the real sample.
- Running the same input again reused the snapshot after checking every file hash.

Evidence: [data layer summary](evidence/data-layer-verification.json). Details: [DATA_MODEL.md](DATA_MODEL.md).

## Athena

| Check | Result |
| --- | --- |
| Real rows | 26, matching local |
| Real no MFA findings | 0 |
| Synthetic rows | 3, matching local |
| Synthetic no MFA findings | 1 |

Terraform created 15 resources, and a follow up plan showed no changes. All queries ran in the workgroup with the 10 MiB scan limit and encrypted results. Uploaded files matched their local hashes. Evidence: [Athena report](evidence/athena-verification.json). Details: [ATHENA.md](ATHENA.md).

## Splunk

The dashboard showed 26 real events, 3 synthetic events, 1 synthetic no MFA finding, and 0 real no MFA findings, matching Athena. A scheduled test alert fired and was then disabled. Details: [SPLUNK.md](SPLUNK.md).

## Controlled IAM attack

A temporary user, a harmless policy, and their attachment were created, detected, and removed, and IAM read back confirmed they were gone. Python, Athena, and Splunk each found the one policy attachment. Details: [INVESTIGATION_IAM_POLICY.md](INVESTIGATION_IAM_POLICY.md).

## Automatic processing

- An existing log file produced 17 records, and running it again reused the output.
- A new CloudTrail delivery was processed automatically into 75 records, and Athena found my test event in it exactly once.
- A deliberately broken event landed in the failure queue after two attempts.

Evidence: [automation summary](evidence/automation-verification.json). Details: [AUTOMATION.md](AUTOMATION.md).

## Alerts, simulation, and monitoring

Scheduled detections posted findings to Slack once each. The attack simulator's actions were all caught, with a median of 10 minutes to detect, and health alarms reported both problems and recoveries. Details: [ALERTS.md](ALERTS.md), [SIMULATION.md](SIMULATION.md), [MONITORING.md](MONITORING.md).

## Log integrity (October 30, 2026)

`aws cloudtrail validate-logs` found **13 of 13 digest files and 144 of 144 log files valid** from October 28, 20:52 UTC to October 31, 01:20 UTC. No log file was altered or deleted.

It reported one gap, from October 29, 06:52 UTC to October 30, 22:20 UTC. That is when I paused the project and logging was stopped, so the gap is expected. The simulator's own `StopLogging` tests last only seconds, which is why the detection rule catches them and digest validation does not.

## Cost

Cost Explorer reported **USD 0.00 for October 2026** across every service the project uses. Usage stayed inside the free tier. CloudFront and Secrets Manager charges in the same account belong to my separate portfolio site. Reading costs needed an inline `ce:GetCostAndUsage` policy, because my admin user had no managed policy slots left.
