# The same events in Splunk

This step ran the same detections in a SIEM and compared the results with Athena. It uses my local Splunk Enterprise install, with files uploaded by hand.

**Result:** the dashboard showed **26 real events, 3 synthetic events, 1 synthetic no MFA finding, and 0 real no MFA findings**, matching Athena exactly. After the controlled IAM test it showed 34 real events and the one real IAM policy attachment.

![Splunk dashboard](images/splunk-dashboard.jpg)

## What is in the repository

- `cloud_detection/splunk_export.py` turns a checked Parquet snapshot into one JSON event per line, labeled as real or synthetic.
- `splunk/searches/` holds the event count, no MFA, and IAM policy attachment searches.
- `splunk/dashboards/cloud_detection_lab.xml` is the dashboard.
- `splunk/alerts/` documents the two scheduled test alerts.

## Export

```powershell
python -m cloud_detection.splunk_export --snapshot work/demo-dataset --sample-kind synthetic --output work/splunk/synthetic-events.ndjson
python -m cloud_detection.splunk_export --snapshot work/live-dataset --sample-kind live --output work/splunk/live-events.ndjson
```

The first command works with the repository's made up sample. The real export contains account details, so it stays private, and Git ignores `.ndjson` files. The exporter keeps each event's original UTC time and never overwrites an existing file.

## Import

1. Create a separate index, `cloud_detection_lab`.
2. Use **Add Data, Upload** with the synthetic file first.
3. Save a source type `cloud_detection_json_utc` based on `_json`, with timestamp field `event_time`, format `%Y-%m-%dT%H:%M:%SZ`, and time zone **GMT**.
4. Run the searches with **All time** selected, since the sample events are older than the default range.
5. Repeat with the real export.

## Searches and dashboard

| Search | Expected |
| --- | --- |
| `event_counts.spl` | 26 real (34 after the IAM test), 3 synthetic |
| `synthetic_no_mfa_login.spl` | 1 event |
| `live_no_mfa_login.spl` | 0 events |
| `iam_managed_policy_attached.spl` | 1 real event |

The dashboard is a Classic (Simple XML) dashboard built from `cloud_detection_lab.xml`. Its outcome table showed 20 successful and 6 failed real API calls, plus 2 successful and 1 failed synthetic logins.

## Alerts

Two private scheduled alerts were tested, one for the synthetic no MFA login and one for the real IAM attachment. Both fired, the evidence was saved, and both were disabled. Their only action was adding to Triggered Alerts, with no outside notifications. See the [alert notes](../splunk/alerts/).

## Problems I hit

- **Wrong time zone.** The first import used my computer's time zone even though the values ended in `Z`, which shifted events out of view. A source type set to UTC fixed it. The searches select that source type, so the 29 mistimed records left in the lab index do not affect the counts.
- **Duplicate fields.** Running `spath` on JSON that Splunk had already extracted doubled every field, so the searches use the existing fields.

## Next step if it were production

Send events automatically with the HTTP Event Collector instead of uploading files by hand.
