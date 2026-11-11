# Querying the data in Athena

This step put the cleaned Parquet files in S3 and ran the same SQL in AWS that I first tested on my computer. It is deployed and working.

## What it creates

Terraform created **15 resources** and changed nothing that already existed:

- A private analytics S3 bucket with public access blocked, encryption, versioning, an HTTPS only policy, and expiration rules.
- An Athena workgroup, `cloud-detection-queries`, that holds the query settings.
- A Glue database with two tables and their partitions. Glue describes the files so Athena knows how to read them.
- Two small Parquet samples: `security_events` (real records) and `synthetic_events` (three made up records). They sit under separate S3 prefixes so a test event is never mistaken for real activity.

## Cost controls

- The workgroup stops any query that would scan more than **10 MiB**, the lowest limit Athena supports, and requires encrypted results.
- Objects expire after seven days.
- A per query limit does not cap total spending, so the real control is tearing the lab down when finished.

See [Athena pricing](https://aws.amazon.com/athena/pricing/).

## Permissions

The deploy user had S3 and CloudTrail access but not Athena or Glue. I added a small inline policy, `CloudDetectionAnalytics`, built from `infra/access/analytics-policy.json.tftpl`. It covers only this workgroup, this Glue database and its tables, and listing names for navigation. IAM Access Analyzer reported no findings for it. Root was not used.

## Deploy and check

From the repository root, prepare the inputs (this writes a private, Git ignored `terraform.tfvars.json`):

```powershell
python scripts/prepare_analytics.py --live-snapshot work/live-dataset --synthetic-snapshot work/demo-dataset --account-id YOUR_ACCOUNT_ID
```

Then plan, review, and apply:

```powershell
terraform -chdir=infra/analytics init
terraform -chdir=infra/analytics test
terraform -chdir=infra/analytics plan -out=analytics.tfplan
terraform -chdir=infra/analytics apply analytics.tfplan
```

Run the query check, which confirms the account and workgroup settings before it starts:

```powershell
python scripts/check_athena.py --live-snapshot work/live-dataset --synthetic-snapshot work/demo-dataset --profile default --output work/athena-results.json
```

## Results

| Check | Result |
| --- | --- |
| Real rows | 26, matching the local snapshot |
| Real no MFA findings | 0 |
| Synthetic rows | 3, matching the local snapshot |
| Synthetic no MFA findings | 1 |

All four queries scanned 322 bytes in total. The uploaded files matched their local hashes when downloaded again. A later controlled IAM test added 8 real records (34 in total), and the IAM rule found its one expected event. See the [evidence report](evidence/athena-verification.json) and the [IAM investigation](INVESTIGATION_IAM_POLICY.md).

## Lessons

- After I attached the policy, IAM's simulator allowed the actions but my existing session was still denied. Refreshing the login fixed it, so I did not need a broader policy.
- The Athena console opens on the default `primary` workgroup. Queries must run in `cloud-detection-queries` for the limits to apply.

## Teardown

Save any evidence first. Then allow data deletion and destroy the module:

```powershell
# set allow_data_deletion = true in the analytics tfvars file, then:
terraform -chdir=infra/analytics plan -out=allow-cleanup.tfplan
terraform -chdir=infra/analytics apply allow-cleanup.tfplan
terraform -chdir=infra/analytics plan -destroy -out=destroy.tfplan
terraform -chdir=infra/analytics apply destroy.tfplan
```

Remove the separately attached `CloudDetectionAnalytics` policy as well, since this module does not manage it.
