# Dataset Compatibility Report

This report describes the supplied files after the repaired mapper was applied.
Exact machine-readable diagnostics are written by the project validation
experiment under `output/experiments/repaired_project_audit/`.

| Dataset | Format | Expected/observed valid records | Notes |
|---|---|---:|---|
| `raw_logs.json` | JSON array | 1,100 | canonical source domains present |
| `sample_logs.csv` | CSV | 2 | canonical sample |
| `sample_logs.xml` | XML | 2 | canonical sample |
| `sample_syslog.log` | RFC-style Syslog | 2 | practical RFC 3164 sample |
| `security_events.csv` | CSV | 3,000 | unknown explicit categories retained |
| `security_events.jsonl` | JSONL | 2,000 | source file contains 2,000 records |
| `security_events.log` | Syslog | 3,000 | practical Syslog subset |
| `security_events.xml` | XML | 3,000 | namespace-safe local-name parsing |
| `privacy_tradeoff_100000.csv` | CSV | 100,000 | generic `attack` label, scenario excluded from detection/ML |
| `privacy_tradeoff_100000.jsonl` | JSONL | 100,000 | semantically aligned with the CSV handoff dataset |

The 2,000-record JSONL security-events file is not silently treated as
equivalent to the 3,000-record CSV/XML files; the observed count is reported.
Unknown domains and unsupported labels remain visible in machine-readable
reports rather than being recoded as benign.
