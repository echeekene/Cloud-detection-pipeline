# Documentation

Start with the [main README](../README.md) for the overview. These pages go deeper, in the order the pipeline was built.

| Page | What it covers |
| --- | --- |
| [ROADMAP.md](ROADMAP.md) | What was built and where each part ended up |
| [DECISIONS.md](DECISIONS.md) | The main design choices and why |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Setting up and tearing down the CloudTrail trail and log bucket |
| [FOUNDATION_REVIEW.md](FOUNDATION_REVIEW.md) | What the first deploy created, its cost, and what was checked |
| [DATA_MODEL.md](DATA_MODEL.md) | How raw logs become clean Parquet rows |
| [ATHENA.md](ATHENA.md) | Querying the data with SQL in Athena |
| [SPLUNK.md](SPLUNK.md) | Running the same detections in Splunk |
| [INVESTIGATION_IAM_POLICY.md](INVESTIGATION_IAM_POLICY.md) | A controlled IAM attack, detected and investigated |
| [AUTOMATION.md](AUTOMATION.md) | Processing new logs automatically with Lambda |
| [API.md](API.md) | The signed, read only findings API |
| [ALERTS.md](ALERTS.md) | Scheduled detections and Slack alerts |
| [SIMULATION.md](SIMULATION.md) | The attack simulator and daily scorecard |
| [MONITORING.md](MONITORING.md) | Health alarms for the pipeline itself |
| [STATE.md](STATE.md) | Terraform state in S3 and teardown order |
| [CICD.md](CICD.md) | Keyless deploys through GitHub Actions |
| [VALIDATION.md](VALIDATION.md) | Every check and its result |
| [LEARNING.md](LEARNING.md) | Lessons learned |
| [runbooks/](runbooks/) | What to do when each detection fires |
