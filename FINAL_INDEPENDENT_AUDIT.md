# Final Independent Technical Audit

Date: 2026-12-06

Scope: read-only inspection and reproduction of the repaired Privacy-Preserving Log Monitoring project. No existing source file, dataset, test, README, documentation, or experiment output was modified. This report is the only new artifact created by this audit.

## Executive conclusion

The repaired project is substantially improved and the saved XGBoost and rule-based headline results are reproducible. The primary XGBoost run reproduces exactly, including the GroupShuffleSplit protocol, zero episode overlap, feature list, confusion matrices, and reported metrics. The supplied 100K CSV and JSONL files produce record-for-record equivalent semantic canonical fields.

The project is not fully research-grade or privacy-safe in every callable path. Direct calls to `PrivacyEngine.apply_l1`, `apply_l2`, or `apply_l3` do not themselves remove arbitrary secret/password/token fields; the normal ingestion pipeline sanitizes before calling them. The XGBoost function also accepts a caller-supplied exclusion set without enforcing mandatory exclusions, although the saved primary experiment passes the correct exclusions. XML malformed-record handling and RFC3164 timestamp/provenance handling remain incomplete. Recommendation: **needs fixes before claiming a fully hardened final implementation**. It is usable for a demonstration if execution is restricted to the validated pipeline and these limitations are disclosed.

## Claim-by-claim verification

| Claim | Status | Evidence / discrepancy |
|---|---|---|
| Alias-based schema mapping, ambiguity reporting, unknown-field retention and provenance exist | Partially verified | `schema.py` implements aliases, provenance, `additional_attributes`, and explicit `status` ambiguity. The XML and Syslog paths do not consistently preserve the same provenance metadata as JSON/CSV. |
| CSV and JSONL produce equivalent 100K canonical records | Partially verified | 100,000 records were ingested from each. All compared semantic canonical fields, including normalized values, provenance, quality issues and additional attributes, matched record-for-record. `source_format` differs (`csv` versus `json`) and `raw_event` necessarily preserves different source evidence, so complete dictionary identity is not expected. |
| Malformed and invalid inputs are safely diagnosed in permissive mode | Partially verified | JSONL and CSV retain adapter errors. XML record normalization errors are not wrapped in a permissive per-record diagnostic path. Syslog supports only its implemented dialect subset. |
| Rule-based predictions are independent of ground truth and identifiers | Verified for the current detector path | Source inspection shows detector reads observable action/result/source/resource fields. Independent mutation of `label`, `is_attack`, `attack_type`, `scenario`, `event_id`, and `episode_id` left a failed-login prediction unchanged (`BRUTE_FORCE`). |
| XGBoost excludes target and identity fields in the saved primary run | Verified for the saved run | Saved configuration excludes `label`, `scenario`, `event_id`, `episode_id`, `actor_id`, `source_ip`, and `destination_ip`; saved feature list is `timestamp`, `action`, `result`, `destination_port`, `bytes_out`. |
| XGBoost cannot receive excluded fields through alternate caller paths | Partially verified | The normal experiment is safe and `label` is explicitly dropped before feature construction. However, `evaluate_xgboost` accepts an arbitrary `excluded_features` argument and does not enforce a mandatory deny-list for scenario/IDs if a future caller supplies an unsafe set. |
| Episode-aware split and zero overlap | Verified | Fresh execution reproduced GroupShuffleSplit, 79,904 train records, 20,096 test records, 73,689/18,423 episode counts, and zero overlap. |
| Same train/test records across L0-L3 | Verified | Fresh execution reproduced the saved protocol and all level metrics; the experiment passes identical train/test indices to each level. |
| XGBoost metrics and positive-class orientation | Verified for saved experiment | Fresh execution exactly reproduced all saved confusion matrices, accuracy, precision, recall, F1, ROC-AUC, PR-AUC and FPR values. Attack is explicitly used as the positive class. |
| Rule-based binary metrics are mathematically consistent | Verified | Saved results and independent calculation agree: L0/L1 TP=1,247, TN=90,909, FP=0, FN=7,844; L2 TP=663, TN=90,909, FP=0, FN=8,428; L3 TP=792, TN=90,909, FP=0, FN=8,299. |
| Generic attacks are not credited as supported categories | Verified | The 100K multiclass reports mark `ATTACK`/`OTHER_ATTACK` as unsupported and do not give BRUTE_FORCE, WEB_RECON or DATA_EXFILTRATION true-positive credit. |
| L1-L3 protect nested identifiers and secrets | Partially verified | Nested actor/IP fields are transformed and pipeline sanitization removes sensitive keys. Direct calls to `PrivacyEngine.apply_l1/l2/l3` on unsanitized dictionaries retain keys such as `token`, `password`, and `api_key`; this is a privacy boundary flaw. |
| Direct-identifier exposure metrics | Partially verified | Independent synthetic checks show L0 exposure and zero recognized direct-identifier exposure after L1-L3 transformations. This does not prove arbitrary secret-value removal when callers bypass pipeline sanitization. |
| k-anonymity diagnostics | Verified for documented calculation | Independent recomputation with QI fields `(actor, source_ip, destination_ip, timestamp, action)` and k=3 gave L0/L1: 99,698 classes, 99,691 violating classes, 99,979 violating records; L2: 71,029/65,647/79,169; L3: 4,854/82/141. These match the saved corrected audit values. |
| Dashboard uses current upload rather than stale experiment output | Verified by source inspection; upload workflow only partially exercised | `app.py` ingests the uploaded temporary file, processes `report.records`, and computes metrics directly. It does not load saved experiment results. Initial Streamlit AppTest ran with zero exceptions. A complete uploaded-file AppTest was not independently completed because the installed AppTest file-uploader API requires a different content injection method than the attempted call. |
| Full test suite passes | Verified | `.venv` run: 41 tests, 0 failures, 0 errors. This confirms current tests pass, not that all required behavior is covered. |

## Independent XGBoost reproduction

Command used:

```powershell
.\\.venv\\Scripts\\python.exe -c "from experiments.independent_csv_xgboost_evaluation import run; import tempfile; d=tempfile.TemporaryDirectory(); r=run(output_dir=d.name); print(r['protocol']); d.cleanup()"
```

The reproduction invoked `run(output_dir=<temporary directory>)`, compared the fresh result with `output/experiments/repaired_csv_xgboost/results.json`, and did not write to the repository output directory.

Result: split metadata matched exactly and every checked metric matched exactly for all levels.

| Level | Confusion matrix (rows: attack, normal) | Accuracy | F1 | ROC-AUC | PR-AUC | FPR |
|---|---|---:|---:|---:|---:|---:|
| L0 | `[[1674, 248], [46, 18128]]` | 0.985370 | 0.985005 | 0.992779 | 0.969029 | 0.002531 |
| L1 | `[[1674, 248], [46, 18128]]` | 0.985370 | 0.985005 | 0.992779 | 0.969029 | 0.002531 |
| L2 | `[[1603, 319], [107, 18067]]` | 0.978802 | 0.978245 | 0.989945 | 0.956555 | 0.005888 |
| L3 | `[[1597, 325], [115, 18059]]` | 0.978105 | 0.977535 | 0.990038 | 0.956332 | 0.006328 |

The saved result is reproducible because the training function, seed, group split, feature list, and preprocessing schema are deterministic. The saved experiment does not persist per-record predictions, so an independently recomputed ROC/PR curve cannot be audited from predictions alone; exact rerun equivalence was used instead.

## Rule-based independent recalculation

The binary conversion is `NONE -> normal` and every non-`NONE` prediction -> attack. Ground truth is derived from the dataset label for evaluation only.

| Level | TP | TN | FP | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| L0 | 1,247 | 90,909 | 0 | 7,844 | 0.921560 | 1.000000 | 0.137169 | 0.241246 | 0.000000 |
| L1 | 1,247 | 90,909 | 0 | 7,844 | 0.921560 | 1.000000 | 0.137169 | 0.241246 | 0.000000 |
| L2 | 663 | 90,909 | 0 | 8,428 | 0.915720 | 1.000000 | 0.072929 | 0.135944 | 0.000000 |
| L3 | 792 | 90,909 | 0 | 8,299 | 0.917010 | 1.000000 | 0.087119 | 0.160275 | 0.000000 |

The low recall is consistent with the detector rules: they require observable failed-authentication, negative-path/sensitive-web evidence, or flagged/sensitive transfer evidence. Generic `ATTACK` records lacking these observable combinations are correctly left unsupported rather than relabeled into a specific category.

## Schema and ingestion findings

Verified implementation strengths:

- JSON object, JSON array, JSONL, CSV, XML and RFC-style Syslog dispatch exists.
- CSV delimiter sniffing supports comma, semicolon, tab and pipe candidates.
- Field names are normalized for case, whitespace and punctuation.
- Explicit mappings are supported.
- Unknown source fields are retained in `additional_attributes`.
- Missing timestamps become deterministic `UNKNOWN_TIMESTAMP`; invalid timestamps are retained with quality issues.
- Invalid IPs are reported by the canonical mapper and rejected by the current adapter path.
- `status` is deliberately ambiguous unless explicitly mapped.

Independent equivalence result:

- 100K CSV: 100,000 records.
- 100K JSONL: 100,000 records.
- Semantic canonical fields: exact equality for all 100,000 aligned records.
- Metadata difference: `source_format` records the actual adapter; `raw_event` preserves the original representation.

Remaining concerns:

1. `CSVAdapter.normalize_record` contains unreachable legacy normalization code after the canonical mapper return. It is dead code and a maintenance hazard.
2. RFC3164 parsing uses the current UTC year for month/day timestamps, so historical year resolution is nondeterministic across years.
3. RFC3164 direct construction does not populate canonical provenance/source-format metadata as consistently as the mapper path.
4. XML namespace handling works for normal namespaced elements, but malformed record errors are not systematically accumulated in permissive mode.

## Privacy findings

Independent nested-field test showed:

- L0 retains raw actor/IP and nested sensitive content, as documented for an unprotected level.
- L1 pseudonymizes actor, source IP and destination IP consistently, including nested recognized identifier keys.
- L2 masks identifiers, truncates timestamps and categorizes actions.
- L3 generalizes identifiers to networks, coarsens timestamps, categorizes results/attack types, and suppresses selected fields.
- The original input object remained unchanged.

Critical limitation: the privacy engine’s public `apply_l1/l2/l3` methods transform a dictionary but do not call `sanitize_record` themselves. The normal `IngestionPrivacyPipeline` does sanitize first, so the dashboard path is safer, but direct engine consumers can produce protected-looking records retaining arbitrary secret/password/token keys. This prevents a full privacy-correctness claim.

## Test-quality audit

The 41 tests are useful regression coverage for aliases, malformed JSONL, deterministic missing timestamps, detector invariance, binary metrics, privacy transformations, and supplied datasets. They are not fully independent of implementation assumptions.

Missing or weak coverage includes:

- no direct XGBoost unit test asserting mandatory exclusion enforcement;
- no persisted per-record ML predictions for independent ROC/PR recomputation;
- no full CSV-versus-JSONL canonical comparison test;
- no malformed XML permissive-mode regression test;
- no RFC3164 year-boundary/determinism test;
- no direct `PrivacyEngine.apply_l1/l2/l3` secret-leakage regression test;
- no complete dashboard upload interaction test in the final audit;
- no adversarial test showing a caller cannot reintroduce ground-truth columns through a custom feature configuration.

## Severity findings

### Critical

None found in the validated saved experiment or detector path.

### High

- Direct privacy-engine calls can retain nested secret/password/token fields unless the caller separately invokes `sanitize_record`.
- XGBoost’s public evaluation function does not enforce a non-overridable mandatory exclusion set; unsafe future callers could include scenario or identifier fields.

### Medium

- XML permissive ingestion does not provide uniformly structured malformed-record diagnostics.
- RFC3164 timestamps use the current year and Syslog records do not consistently preserve canonical provenance.
- Saved ML outputs lack per-record predictions, limiting independent auditability of ROC-AUC and PR-AUC beyond deterministic reruns.

### Low

- Dead legacy code remains after the CSV adapter’s unconditional return.
- Existing tests emphasize current implementation behavior and do not cover all dataset-independent cases requested by the project specification.

## Reproduction and validation commands

```powershell
.\\.venv\\Scripts\\python.exe -m unittest discover -q
.\\.venv\\Scripts\\python.exe -m compileall -q app.py universal_ingestion privacy_engine threat_engine experiments tests
.\\.venv\\Scripts\\python.exe -m pip check
.\\.venv\\Scripts\\python.exe -c "from streamlit.testing.v1 import AppTest; at=AppTest.from_file('app.py').run(timeout=30); print(len(at.exception))"
```

Observed test result: `Ran 41 tests in 96.146s — OK`.

## Recommendation

**Needs fixes before a fully research-quality or hardened final claim.** The repaired implementation is suitable for a controlled final-year demonstration when run through the validated ingestion pipeline, with the documented limitations stated explicitly. Before presenting it as complete, enforce privacy sanitization inside the privacy-engine boundary, enforce mandatory XGBoost exclusions, and add the missing XML/Syslog/privacy/dashboard regression tests.
