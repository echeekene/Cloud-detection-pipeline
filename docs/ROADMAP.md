# Build plan

I built this project to learn cloud security and data processing. This page records what was built, where each part ended up, and what could come next.

## Progress

| Part | What I wanted to learn or build | Result |
| --- | --- | --- |
| Local example | Read a log and spot a login without MFA | Done with made up events |
| AWS setup | Use Terraform, S3, and CloudTrail | Done; real log delivery checked |
| Clean the data | Read compressed files, handle bad records, write Parquet | Done; runs automatically through Lambda |
| Query in AWS | Put the cleaned files in S3 and query them with Athena | Done; expected findings verified |
| Splunk | Send events to a SIEM and build an alert and dashboard | Done with exported samples in a local Splunk |
| Detections | Run MITRE ATT&CK rules on a schedule and alert in Slack | Done; six detections every 15 minutes with deduplicated alerts |
| Simulations | Generate controlled attacks and measure what gets caught | Done; every simulated attack caught, median 10 minutes to detect |
| Automation | Process new logs as soon as they arrive | Done; replay and failure handling verified |
| Findings API | Read findings through a protected API | Done; 403 unsigned, 200 signed. See [API.md](API.md) |
| Monitoring | Alert when the pipeline itself breaks | Done; eight health alarms. See [MONITORING.md](MONITORING.md) |
| CI/CD | Deploy without stored AWS keys | Done; GitHub OIDC with approval before deploy. See [CICD.md](CICD.md) |
| Finish and clean up | Record costs, pause, and remove lab resources | Costs recorded and schedules paused; AWS teardown planned before November 15, 2026 |

## What I kept simple

1. Started with one CloudTrail detection before adding more rules.
2. Processed small samples by hand before automating the full path.
3. Used a local Splunk installation instead of building event forwarding.
4. Tested only with made up or controlled activity, and kept MFA and normal account logging in place.

## Budget

The project ran in an existing AWS account in US East (N. Virginia) with a limit of **$20 for the whole build**. October cost came to USD 0.00 inside the free tier (see [VALIDATION.md](VALIDATION.md)). A $5 monthly budget alert gives early warning but does not stop spending, so the schedules were paused in November to keep cost near zero until teardown.

## Current state

The pipeline is complete. Detections, simulations, and the scorecard are paused, everything else stays deployed until teardown, and all of it can be resumed by setting `enabled = true` in the alerts and simulator modules. Teardown removes the AWS resources with Terraform, including the deployer group and policy, while the code, documentation, and evidence stay in this repository.

## Ideas for later

- Explain each finding in plain English with AI.
- Ask questions about the logs in plain English through the API.
- A small website for browsing findings.
- A star schema in place of the current single normalized event table.
