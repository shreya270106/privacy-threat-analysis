# Root-Cause Audit

## Scope and evidence

This audit covers the ingestion adapters, canonical schema, privacy pipeline,
rule detector, metrics, XGBoost code, dashboard, experiment scripts, tests,
configuration, supplied datasets, and existing reports. The audit was
performed before the repair phase. Existing datasets and experiment outputs
were not modified.

The current unit suite contains 32 tests and passes, but the suite is not yet
dataset-independent and does not cover all supported formats, mapping
ambiguity, provenance, coverage diagnostics, or metric edge cases.

## Current data flow

```text
file extension
  -> adapter.read_file(strict=True)
  -> NormalizedLog.from_mapping()
  -> to_dict(include_raw=False)
  -> PrivacyEngine.apply_l0/l1/l2/l3
  -> detect_attack(record)
  -> evaluate_predictions(records, predictions)
  -> Streamlit JSON/table output
```

The dashboard calls `ingest_detailed()` and then independently calls
`IngestionPrivacyPipeline.process_file()`, so the uploaded file is parsed
twice. The dashboard currently displays privacy metrics and the legacy
multiclass threat metrics, but not a complete ingestion mapping/coverage
report or the binary metrics.

## Findings by stage

### Ingestion and dispatch

* Extension dispatch supports `.json`, `.jsonl`, `.csv`, `.log`, `.syslog`, and
  `.xml`, but format detection is extension-only. Content-based fallback is not
  implemented.
* `JSONAdapter` reads the entire file into memory. JSONL malformed lines raise
  in strict mode rather than producing a complete quality report in permissive
  mode because the line loop raises immediately.
* CSV parsing is fixed to the comma delimiter and does not normalize header
  case/whitespace or support configured alternate delimiters.
* `XMLAdapter` finds child elements by unqualified names. Namespaced XML
  children and many nested event structures are therefore not mapped
  consistently. Unknown XML elements are not retained in a structured
  additional-attributes field.
* `SyslogAdapter` implements a practical subset, not a general RFC 3164/5424
  parser. RFC 3164 timestamps use the current year, which is nondeterministic
  around year boundaries. RFC 5424 parsing assumes a narrow structured body.
* `UniversalIngestionEngine.ingest_detailed()` returns one static mapping
  dictionary rather than per-dataset/per-record mapping provenance, ambiguity,
  missing-field diagnostics, or unknown-field diagnostics.
* Strict/permissive behavior is inconsistent across adapters. XML and Syslog
  do not consistently collect every malformed record error in the report.

### Canonical schema and mapping

`NormalizedLog.from_mapping()` recognizes a small set of exact, case-sensitive
field names. It does not generally support aliases such as `time`, `event_time`,
`datetime`, `client_ip`, `remote_addr`, `operation`, `status`, or
`event_category`, and it does not normalize header whitespace/case.

The canonical object omits first-class fields required by the project scope:
destination IP, source domain, severity, event category, destination port,
bytes out, provenance, mapping diagnostics, and additional attributes. A few
fields are copied into `resource_details`, but only a hard-coded subset is
retained; arbitrary source fields are not represented in analytical outputs.

The `raw_event` is retained on in-memory objects but is removed before privacy
processing. There is no separate secure evidence store or provenance object,
so source-to-canonical traceability is incomplete.

Missing timestamps are replaced with `datetime.now(...)`. This is
nondeterministic and fabricates an event value. Invalid timestamps are returned
as their original strings instead of being rejected or reported as conversion
failures. Source IP is validated, but destination IP is not validated.

`bool_value()` recognizes a small truth vocabulary. Unknown boolean strings
silently become false. The attack-label mapper preserves many unknown labels,
which is safer than mapping them to normal, but missing labels default to
`NONE` and there is no explicit missing/ambiguous label state.

### Ground truth and detection separation

The current rule detector does not read `label`, `scenario`, `attack_type`,
`is_attack`, `event_id`, or `episode_id`; existing invariance tests cover this
for selected records. XGBoost primary audit calls exclude the target and
identity fields.

However, the boundary is implicit rather than represented in a typed event
model. Ground truth remains inside the same protected record dictionaries as
observable event data. The dashboard passes these mixed dictionaries into the
detector, relying on detector discipline.

`evaluate_predictions()` uses `bool(log.get("is_attack"))`. If an unnormalized
record contains the string `"false"`, Python treats it as true. The separate
binary helper also converts unknown label strings to false, which can silently
turn unknown ground truth into normal. These are evaluation correctness risks.

### Attack-label normalization

`ATTACK_LABEL_MAP` supports a few specific and privacy-generalized categories,
but it does not define a configurable vocabulary for normal, generic attack,
unknown, missing, and ambiguous labels. `ATTACK` and `OTHER_ATTACK` are
preserved as unsupported categories, which is correct, but unknown labels are
not reported as a distinct ground-truth quality state.

### Source-domain inference

The detector contains a local action-based fallback for a few handoff actions.
It is not a reusable configurable mapping layer and does not record why a
domain was inferred. Explicit unknown domains remain unknown, but there is no
ingestion diagnostic showing the count or reason for unknown domains.

### Rule detector

Rules use normalized `source_type`, `action`, `result`, and selected nested
resource fields. They return only a category string. No rule identifier,
explanation, confidence, required-field status, or insufficient-evidence state
is returned.

`NONE` currently conflates at least three states: benign/no signal, unsupported
event semantics, and insufficient observable data. This explains why datasets
with generic `ATTACK` labels can appear to have zero detections without the
dashboard showing whether the detector lacked evidence.

The data-exfiltration condition contains mixed `and`/`or` precedence and is
difficult to audit safely. Rules also have no formal rule registry or per-rule
tests for false-positive risks.

### Metrics

The existing multiclass evaluator correctly avoids counting generic `ATTACK`
as a supported category, and it emits a confusion matrix. It does not provide
macro/weighted F1, coverage, unknown predictions, rejected/unsupported record
counts, or denominator definitions.

Binary metrics now exist for the 100K audit, but they are not integrated into
the dashboard or a general evaluation report. Unknown labels must not silently
become normal. Category mismatch, binary detection, unsupported ground truth,
and insufficient evidence need separate fields.

### XGBoost

`threat_engine.ml.evaluate_xgboost()` uses `XGBClassifier.fit`, `predict`, and
`predict_proba`. Explicit group-aware splits can be supplied and the corrected
experiments reuse indices across levels. The default excluded set is only
`scenario`, `event_id`, `episode_id`, and `label`; `run_ml_experiment.py` does
not add identity exclusions, so default and privacy-aware experiment paths are
not equivalent.

The feature encoder is training-schema based except for the shared action
vocabulary. Unknown categorical codes are represented by `-1`, then passed to
XGBoost. `privacy_levels()` assumes the handoff columns exist and is not a
dataset-independent privacy adapter. ML evaluation is binary-only for the
100K target and does not provide a general multiclass/coverage report.

### Privacy engine

L0 is a deep copy of normalized records but is explicitly unprotected. L1
pseudonymizes top-level actor and source IP with keyed HMAC. L2/L3 transform
top-level identifiers and selected nested destination IP values. L1 does not
transform nested identifiers. Sensitive-key sanitization removes sensitive
keys recursively, but arbitrary sensitive values under non-sensitive key names
can remain, and source evidence is not stored separately.

L2/L3 transformations are copy-based and do not overwrite inputs. Privacy
metrics use a documented quasi-identifier tuple, but the general pipeline does
not expose a complete mapping/coverage report. The k-anonymity diagnostic is an
empirical diagnostic only; no differential privacy guarantee is claimed.

### Dashboard

The dashboard uses the rule detector only and labels that fact. It does not
run XGBoost. It parses twice, does not display the ingestion field mapping,
unknown-domain counts, rejected/unsupported record reasons, or separate binary
and multiclass results. It can display ground-truth-bearing canonical fields
in the table without a clear ground-truth/observable separation.

Temporary uploaded files are not removed after processing. Large files are
materialized four times by `process_file`, which is a memory risk for the 100K
dataset.

### Tests and documentation

The current 32-test unittest suite covers supplied examples and selected
regressions, but not namespaced XML, alternate CSV delimiters, mapping
ambiguity, malformed permissive ingestion, deterministic missing timestamps,
destination-IP validation, unknown labels, no-attack/all-attack datasets,
duplicate records, column-order invariance, or full dashboard metric display.

The README documents the earlier architecture and experiments but does not
specify a formal schema-mapping contract, field provenance, coverage
denominators, or the distinction between insufficient evidence and benign
events.

## Root causes of inconsistent results

1. Dataset-specific field names are handled by exact-name heuristics rather
   than a centralized, configurable mapping layer.
2. The canonical schema is too narrow and drops provenance/additional fields,
   so semantically equivalent inputs reach the detector differently.
3. Missing/invalid values are fabricated or silently coerced instead of being
   represented as quality states.
4. Unknown and generic attack labels are mixed with supported category labels
   without a central label-state model.
5. Detector `NONE` conflates no evidence, unsupported semantics, and benign
   events; there is no explainable detection outcome.
6. Evaluation paths mix binary detection and multiclass category correctness,
   and coverage/unsupported denominators are incomplete.
7. XGBoost defaults and privacy-aware scripts do not share one enforced feature
   contract.
8. The dashboard does not use the same quality and metric report contract as
   experiments.

## Repair constraints

The repair should introduce a centralized schema mapper and quality report,
extend the canonical representation without changing existing field meaning,
make ground truth explicitly evaluation-only, preserve UNKNOWN/unsupported
states, add explainable detector outcomes without weakening rules, and provide
separate binary/multiclass/coverage metrics. Existing datasets and experiment
outputs must remain unchanged; repaired outputs must be written to a new
directory.
