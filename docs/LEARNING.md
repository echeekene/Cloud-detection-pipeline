# Lessons learned

What building this taught me, in plain terms.

**Logging on is not the same as logs arriving.** I first confirmed the trail was logging, then waited for files and found my own test action inside one. Only the second check proves collection works.

**A budget alert does not stop spending.** It only warns. The real cost control is pausing schedules and tearing the lab down when done.

**A missing MFA value is not "No".** The no MFA rule only fires when a console login explicitly records no MFA. Treating missing data as a finding would create false alarms.

**Running the same input twice can count events twice.** The processor checks file hashes and reuses a finished snapshot for an exact rerun, and the alert runner records every finding it has sent so Slack never gets the same one twice.

**New permissions can need a fresh session.** After I attached the Athena policy, IAM's simulator allowed the actions, but my existing session was still denied. Refreshing the login fixed it without widening the policy.

**Athena needs files plus a description of them.** S3 holds the Parquet files, Glue describes their columns and partitions, and Athena uses both. I compared row counts with the local output to make sure they agreed.

**A query finding is not yet an alert.** Finding something with SQL is one step. Scheduling the query, deciding when to notify, and confirming the message arrives are separate steps, which is why alerting became its own module.

**Time zones break things quietly.** My first Splunk import read the times but used my computer's time zone, which shifted every event. Setting UTC explicitly fixed it.

**Extracting JSON twice duplicates fields.** Splunk had already extracted the JSON, and running `spath` again doubled the values. I removed the extra step from the searches.

**Debug with the logs, not guesses.** When GitHub's OIDC login failed, CloudTrail's `AssumeRoleWithWebIdentity` events showed exactly what GitHub sent, which fixed the trust policy in one change.
