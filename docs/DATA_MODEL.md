# How the logs are cleaned and stored

The processor turns each valid CloudTrail event into one row in a Parquet table. The original logs are never changed, so every result can be checked against its source. The same code runs on my computer and inside the processing Lambda.

Terms used below:

- **Normalize:** give every event the same field names and types.
- **Partition:** group rows into folders, one per day and region, so queries read less data.
- **Quarantine:** set bad or conflicting records aside for inspection.
- **Snapshot:** the complete output of one run.
- **Manifest:** a small file listing the output files and record counts.

## Run it locally

With Python 3.11 or newer, from the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".[test]"
.\.venv\Scripts\python.exe -m cloud_detection etl --input examples/cloudtrail.json --output work/demo-dataset
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

`--input` can be repeated, or pointed at a folder of `.json` and `.json.gz` files.

## Output layout

```text
snapshot/
  parquet/
    event_date=<UTC day>/
      region=<AWS region>/
        part-00000.parquet
  quarantine/
    records.jsonl
  manifest.json
  _SUCCESS
```

Partitions come from the event's own UTC time and region, not from when the file arrived. Files use Snappy compression and a fixed schema, so a column that happens to be empty never changes type.

## What one row contains

| Field | Type | Meaning |
| --- | --- | --- |
| event_id | string | CloudTrail event ID |
| event_time | timestamp (ms) | When it happened, in UTC |
| event_time_iso | string | Same time with full source precision |
| event_source | string | AWS service, such as `iam.amazonaws.com` |
| event_name | string | Action, such as `AttachUserPolicy` |
| account_id | string, optional | Account the event belongs to |
| source_ip | string, optional | Caller address, or a service name |
| principal | string, optional | Who did it (identity ARN) |
| principal_type | string, optional | Kind of identity, such as `IAMUser` or `Root` |
| outcome | string | success, failure, or unknown |
| error_code | string, optional | AWS error, when there was one |
| mfa_used | boolean, optional | MFA on a console login, only when the event says so |
| event_date, region | partition | UTC day and region |

Two rules matter for detections:

- **Outcome.** Console logins use the login response. Other API calls count as failures only when there is an error code.
- **MFA.** `Yes` and `No` become true and false. A missing value stays empty and is never treated as "No", so the no MFA rule only fires on explicit evidence.

## Data quality

- Records with missing IDs, bad timestamps, or invalid fields are rejected one at a time. Valid records next to them still load.
- Unreadable files (bad gzip or JSON) are counted as failed documents.
- Exact duplicates become one row. Duplicates that share an event ID but differ in content are all quarantined, so the processor never guesses which one is right.
- The manifest always balances: records seen = accepted + duplicates + quarantined.

Quarantine files can contain account details, so they stay private and out of Git.

## Running it again

Running the exact same input reuses the existing output after checking every file's hash. New input needs a new output folder. Output is written to a temporary folder and renamed into place when complete, so a failed run never leaves a half written snapshot. The command exits with 2 when any records were rejected, and 0 when the snapshot is clean.

Default limits are 1,000 files, 8 MiB per document, and 64 MiB in total. Larger workloads would need streaming.

## SQL

- `sql/schema/security_events.sql` is the table definition template. Terraform creates the real Glue tables.
- `sql/detections/console_login_without_mfa.sql` takes a start day, end day, and region as parameters, so no input is ever pasted into the SQL.

I tested the SQL locally with DuckDB first, then in Athena. Both gave the same results. See [ATHENA.md](ATHENA.md).

## Results

- Three real CloudTrail files gave 26 accepted records with no duplicates or rejects, and SQL read back all 26.
- The real sample had no logins without MFA. I did not create an insecure login to make one.
- The three event synthetic sample produced exactly one no MFA finding.
- Running the same input again reused the snapshot without writing new files.

See the [local evidence](evidence/data-layer-verification.json).
