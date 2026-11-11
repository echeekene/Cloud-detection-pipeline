# Design decisions

Short notes on the main choices and why I made them.

## Keep MFA on

The real account stays protected. The no MFA login rule is tested with made up events, so I could practice detecting a weakness without creating one.

## Build one piece at a time

I added one working piece before starting the next: log collection, then local cleaning, then Athena, then Splunk, then automation, then alerting. Each step was checked in AWS before moving on.

## Use a separate bucket and trail

The project has its own S3 bucket and CloudTrail trail, so everything Terraform created is easy to see and remove. The existing account trail was left alone. Terraform also checks the account ID so it cannot deploy to the wrong account.

## Make deleting logs a deliberate step

The bucket keeps object versions, and Terraform will not empty it unless deletion is switched on first. That leaves time to save evidence before teardown.

## Test locally before using the cloud

Python unit tests and Terraform mock tests run without touching AWS. I still verified the real bucket and a delivered log, because a passing local test does not prove AWS delivery works.

## One complete dataset per run

Each run writes a full, self contained snapshot. Exact repeats count once, and conflicting copies are set aside instead of guessed. This kept the first version simple and easy to check.

## Store times in UTC

Event times are converted to UTC before files are grouped by day, so partitions match no matter where the code runs. See [DATA_MODEL.md](DATA_MODEL.md).

## Upload to Splunk by hand first

Splunk was already installed locally. Uploading small files first let me check the fields and compare results with Athena before considering automatic forwarding. A separate index keeps the project apart from other Splunk data.
