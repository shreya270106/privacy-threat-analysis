# Remediation Report

## Phase 1 — security and reliability

- Protected privacy APIs now recursively sanitize nested dictionaries and arrays at the L1-L3 public transformation boundary. L0 remains explicitly unprotected.
- XGBoost now has a centralized forbidden-feature policy covering labels, ground truth, scenarios and identifiers. Unsafe caller-supplied policies fail loudly, and training/test schemas must match after exclusions.
- XML parse failures, unsupported structures, record-level normalization failures and missing timestamp/action fields are visible in detailed reports.
- RFC3164 Syslog no longer invents the current year. Without an explicit `reference_year`, it preserves the original month/day string and emits `UNKNOWN_TIMESTAMP` with a diagnostic. With a reference year, it records the resolved timestamp and provenance.

## Phase 2 — evidence integrity

SHA-256 source manifests, verification, processing configuration, schema version and event-level source references are implemented. Hashes are documented as change detection only, not authenticity or immutable custody proof.

## Phase 3 — explainable AI

XGBoost-native TreeSHAP prediction contributions are generated for L0-L3 using only permitted features. Global importance, local explanations, machine-readable results and four plots were generated under `output/experiments/repaired_explainability/`.

## Phase 4 — correlation

Observable-only, time-window correlation produces inferred investigation groups with relationship reasons and source references. It never uses labels or treats correlation as attack confirmation.

## Phase 5 — public datasets

CICIDS2017 and UNSW-NB15 configurations document official sources, field mappings, label semantics, identifier exclusions and splitting policies. Neither dataset was locally available; evaluation remains pending and no external results were fabricated.

## Phase 6 — dashboard

The dashboard now shows evidence manifests and verification status, provides source-manifest and timeline exports, and displays inferred timelines separately from binary/multiclass detector metrics.

## Remaining limitations

- Public-dataset evaluation is pending local acquisition and license review.
- The dashboard currently reports rule-based detection for uploads; the saved XGBoost benchmark remains a separate experiment workflow.
- Hashes do not establish authenticity or immutability.
- TreeSHAP values explain model behavior, not causality.
