# Setting up the log foundation

This guide covers the first module, `infra/foundation`: the dedicated CloudTrail trail and the raw log bucket. Later modules are deployed through GitHub Actions (see [CICD.md](CICD.md)). The foundation stays a manual deploy.

## What it creates

- One S3 bucket for raw logs with public access blocked, bucket owner enforced ownership, SSE-S3 encryption, versioning, and an HTTPS only policy.
- Expiration rules that remove logs after 30 days.
- One multi region CloudTrail trail recording read and write management events, including global services such as IAM, with log file validation on.
- A bucket policy that lets only this trail write, and only to this account's prefix, following [AWS guidance](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html).

It does not create VPC Flow Logs or S3 data events.

## Before deploying

1. Turn on MFA for root and for the human user, and use temporary credentials for Terraform. Never put keys or passwords in the repository.
2. Check existing trails. This module adds its own trail and does not change any other.
3. Set a budget alert. This module does not create one.
4. Install AWS CLI v2 and Terraform 1.11 or later.

```powershell
$env:AWS_PROFILE = "your-lab-profile"
aws sts get-caller-identity
Copy-Item infra/foundation/terraform.tfvars.example infra/foundation/terraform.tfvars
```

In `terraform.tfvars`, set the account ID that STS printed and keep `allow_log_deletion = false`. Terraform refuses to run against any other account.

## Plan and apply

```powershell
terraform -chdir=infra/foundation init -backend-config=../backend.hcl
terraform -chdir=infra/foundation test
terraform -chdir=infra/foundation plan -out=foundation.tfplan
terraform -chdir=infra/foundation show foundation.tfplan
terraform -chdir=infra/foundation apply foundation.tfplan
```

The plan should show only the bucket, its settings, and the trail. A saved plan applies without asking again, so review it first. State is stored in S3 (see [STATE.md](STATE.md)).

## Verify delivery

```powershell
$trailArn = terraform -chdir=infra/foundation output -raw trail_arn
aws cloudtrail get-trail-status --name $trailArn --region us-east-1
$logPrefix = terraform -chdir=infra/foundation output -raw cloudtrail_log_prefix
aws s3 ls $logPrefix --recursive
```

Confirm `IsLogging` is true with a recent delivery and no errors. Then do a harmless action and find its event in a delivered file. An applied plan alone does not prove logs are arriving.

What I found: 3 delivered files with 26 records, my test `GetBucketVersioning` call inside them, AES256 encryption on every file, and no delivery errors. A follow up plan showed no changes. See [VALIDATION.md](VALIDATION.md).

## Teardown

Destroy the other modules first, in the order in [STATE.md](STATE.md). Export any evidence you want to keep, then:

1. Set `allow_log_deletion = true` in `terraform.tfvars` and apply it, so Terraform is allowed to empty the bucket.
2. Plan and apply the destroy.

```powershell
terraform -chdir=infra/foundation plan -out=teardown-opt-in.tfplan
terraform -chdir=infra/foundation apply teardown-opt-in.tfplan
terraform -chdir=infra/foundation plan -destroy -out=destroy.tfplan
terraform -chdir=infra/foundation show destroy.tfplan
terraform -chdir=infra/foundation apply destroy.tfplan
terraform -chdir=infra/foundation state list
```

The state list should be empty, and the trail and bucket should be gone in AWS. This permanently deletes the lab logs.

## Trade offs

- SSE-S3 instead of a customer managed KMS key keeps cost and setup low. Production would want KMS for tighter key control.
- 30 day expiry suits a short lab, not long term audit retention.
- There is no Object Lock, so a powerful enough admin could still delete logs. Log file validation would show that a file was changed or removed.
