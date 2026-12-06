# Final Validation Report

Date: 2026-12-06

## Validation status

The remediation was implemented incrementally and validated without modifying original datasets or overwriting the earlier experiment directories.

- Full unit/integration suite: **51 passed, 0 failed**.
- Python compilation: **passed**.
- `pip check`: **No broken requirements found**.
- Streamlit upload workflow through `AppTest`: **0 exceptions**.
- XGBoost preservation rerun: **protocol and all checked metrics unchanged**.
- Public external-dataset evaluation: **not performed** because the datasets are not available locally.

## Commands executed

```powershell
.\.venv\Scripts\python.exe -m unittest discover -q
.\.venv\Scripts\python.exe -m compileall -q app.py evidence_integrity.py universal_ingestion privacy_engine threat_engine experiments tests
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m experiments.explainability_audit
.\.venv\Scripts\python.exe -m experiments.public_dataset_compatibility
```

Dashboard smoke validation uploaded `data/sample_logs.csv` through Streamlit AppTest. It displayed valid records `2`, invalid records `0`, inferred incident groups `2`, three dataframes, and five download controls with no exceptions.

## Phase results

### Privacy and feature safety

Direct L1-L3 calls now recursively sanitize nested dictionaries and arrays. Tests cover passwords, secrets, tokens, API keys, credentials and refresh tokens while preserving safe fields. L0 remains explicitly unprotected.

XGBoost validation now rejects forbidden fields that are not explicitly excluded and rejects train/test feature-schema mismatches. The saved primary feature set remains:

```text
timestamp, action, result, destination_port, bytes_out
```

### XML and Syslog

XML malformed files, unsupported structures, record-level failures and missing timestamp/action fields are reported. RFC3164 Syslog preserves the original timestamp string and emits `UNKNOWN_TIMESTAMP` unless an explicit `reference_year` is supplied. Resolved timestamps and Syslog provenance are recorded.

### Evidence integrity

The ingestion report now includes:

- original filename and import path;
- SHA-256 digest;
- file size and UTC import timestamp;
- detected format;
- schema-mapping version;
- field mapping and processing configuration;
- transformation sequence metadata;
- event-level source filename, format and one-based record index.

Tamper verification was tested by changing a temporary evidence file after manifest creation; verification changed from `unchanged=True` to `unchanged=False`.

Hashes are documented as change detection only. They do not prove authenticity, custody or immutable storage.

### Explainability

`experiments.explainability_audit` executed successfully using XGBoost-native TreeSHAP prediction contributions. It generated explanations for 20,096 test records at each privacy level, with 25 local explanations saved per level.

Outputs:

- `output/experiments/repaired_explainability/explainability_results.json`
- `output/experiments/repaired_explainability/global_feature_importance.csv`
- `output/experiments/repaired_explainability/feature_importance_L0.png`
- `output/experiments/repaired_explainability/feature_importance_L1.png`
- `output/experiments/repaired_explainability/feature_importance_L2.png`
- `output/experiments/repaired_explainability/feature_importance_L3.png`

The original XGBoost metrics were preserved exactly. `result` was the largest mean-absolute TreeSHAP contributor at L0/L1; `bytes_out` was largest at L2/L3. These are model explanations, not causal claims.

### Event correlation

The correlation module groups events only through observable context and a configurable time window. It excludes ground truth and identifiers from grouping logic, preserves source references, records relationship reasons, and labels every group as inferred rather than confirmed.

### Public datasets

Compatibility configurations were created for CICIDS2017 and UNSW-NB15. They document official sources, label mappings, field mappings, identity exclusions and time/session-aware split policies. No external dataset was downloaded or evaluated, so no external performance results are claimed.

## Supplied-data end-to-end validation

The final pipeline run processed:

| Dataset | Valid records |
|---|---:|
| `data/raw_logs.json` | 1,100 |
| `data/sample_logs.csv` | 2 |
| `data/sample_syslog.log` | 2 |
| `data/sample_logs.xml` | 2 |
| `data/security_events.csv` | 3,000 |
| `data/security_events.jsonl` | 2,000 |
| `data/security_events.log` | 3,000 |
| `data/security_events.xml` | 3,000 |
| `data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.csv` | 100,000 |
| `data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl` | 100,000 |

Results are saved under `output/experiments/final_validation/`.

The 100K CSV and JSONL semantic canonical records remain equivalent for aligned records; their source-format and raw-evidence metadata correctly identify their distinct inputs.

## Preserved outputs and limitations

Existing audit and repaired experiment directories were preserved. New outputs are under:

- `output/experiments/final_validation/`
- `output/experiments/repaired_explainability/`
- `output/experiments/public_dataset_compatibility/`

Remaining limitations:

1. CICIDS2017 and UNSW-NB15 performance evaluation is pending local acquisition and license review.
2. The dashboard’s upload path remains rule-based; XGBoost and TreeSHAP are separate controlled experiment workflows and are not substituted into upload metrics.
3. Correlation is an investigative aid and never confirms an attack.
4. TreeSHAP explains learned model behavior but is not causal analysis.
5. Syslog support remains a practical subset of RFC3164/RFC5424 vendor dialects.

No commit or push was performed.
