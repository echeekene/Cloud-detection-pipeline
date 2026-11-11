# Foundation review

The first goal was to collect real account logs in a separate, protected bucket. This page records what was created, how cost was kept low, and what was checked.

## What was created

Region: US East (N. Virginia), `us-east-1`. Terraform applied **8 additions, 0 changes, 0 deletions**:

1. A dedicated raw log S3 bucket.
2. Public access blocked.
3. Bucket owner enforced object ownership.
4. Default SSE-S3 encryption.
5. Versioning.
6. Lifecycle rules for log expiry.
7. An HTTPS only bucket policy that lets only the new trail write to this account's prefix.
8. A multi region management event trail with global services and log file validation.

The existing account trail was left unchanged.

## Cost

The limit for the whole build was **USD 20**. This module adds no EC2, NAT gateways, databases, customer managed KMS keys, CloudTrail Insights, or CloudTrail Lake. The first copy of management events delivered to S3 has no CloudTrail charge, and S3 storage for a small lab is cents. October 2026 cost came to USD 0.00 (see [VALIDATION.md](VALIDATION.md)).

The account also has a **$5 monthly budget** with alerts at $4.25 actual, $5 actual, and $5 forecast. Alerts warn but do not stop spending, so tearing the lab down is the real cost control.

## What was checked

- Deployed with my MFA protected IAM user, not root.
- Bucket protections, retention, delivery policy, and trail settings were read back from AWS.
- 3 delivered log files held 26 records, including my own test `GetBucketVersioning` call. Every file was encrypted, and CloudTrail reported no delivery errors.
- A follow up plan showed no drift.
- Log file integrity was later validated: 144 of 144 files intact.

Evidence: [foundation summary](evidence/foundation-verification.json). Screenshots with account details are kept private, outside Git.
