# Architecture and Data Flow

## Components

```text
Source file
  -> UniversalIngestionEngine
       -> format adapter
       -> NormalizedLog.from_mapping / SchemaMapper contract
       -> IngestionEngine.Report (mapping + quality diagnostics)
  -> PrivacyEngine (copy-based L0/L1/L2/L3)
  -> observable event view
       -> rule detector / explainable detector result
  -> evaluation boundary
       -> binary detection metrics
       -> compatible multiclass category metrics
       -> coverage and data-quality metrics
  -> dashboard / reproducible experiment outputs
```

## Data boundaries

Raw source evidence is retained on the in-memory `NormalizedLog.raw_event` and
is excluded by `to_dict(include_raw=False)` before analytical privacy output.
Canonical values carry `provenance`, `quality_issues`, and
`additional_attributes`. Additional attributes are preserved for auditability,
but are not automatically detector features.

Ground truth is evaluation-only: `label`, `is_attack`, `attack_type`,
`scenario`, `episode_id`, and `event_id` are not read by the rule detector.
XGBoost feature construction excludes target, scenario, event/episode IDs, and
identity fields for the privacy-aware model.

## Privacy levels

* L0: normalized, unprotected deep copy.
* L1: keyed HMAC pseudonyms for direct identifiers, including supported nested
  identifier fields.
* L2: masking, minute timestamps, action/result generalization, and nested
  identifier masking.
* L3: coarser timestamps, network/actor generalization, stronger categorical
  generalization, and configured suppression.

All levels operate on copies. Original inputs and normalized source evidence
are not overwritten.

## Evaluation separation

Binary evaluation maps normal/benign to 0 and attack/malicious to 1. Any
non-`NONE` detector prediction is a binary alert. Multiclass evaluation only
credits explicitly compatible supported categories and reports unsupported
ground truth and category mismatches separately.

XGBoost evaluation uses fixed episode-aware indices reused across privacy
levels. Saved configurations record the target, excluded fields, features,
seed, group split, and class distribution.
