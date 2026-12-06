# Privacy-Preserving Log Monitoring and Security-Privacy Tradeoff

This project ingests heterogeneous security logs, maps them to a canonical schema, produces four privacy levels, and evaluates an independent rule-based detector. An optional XGBoost module provides leakage-aware ML experiments on the supplied 100,000-record dataset.

## Architecture

```text
JSON / JSONL / CSV / XML / RFC3164 / RFC5424
              |
      Universal Ingestion + validation
              |
       Canonical NormalizedLog
              |
        Privacy Engine L0-L3
          /              \\
  Protected outputs       Threat evaluation
                              |\\
                       rules + XGBoost
                              |
                 metrics, reports, dashboard
```

Raw source evidence is retained only inside in-memory normalized objects and is excluded from analytical outputs. L0 is normalized but unprotected; L1 uses keyed HMAC pseudonyms; L2 masks and generalizes; L3 applies stronger generalization. Privacy metrics are empirical indicators, not formal differential-privacy guarantees.

## Installation

Python 3.12 is recommended and was validated on Windows. Python 3.14.3 is not the selected validation target because native scientific/ML wheels may lag that release. Create an isolated environment and run:

```powershell
py -3.12 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
```

## Run the application

```powershell
streamlit run app.py
```

The dashboard labels rule-based results separately from XGBoost results. L0 is explicitly unprotected and should not be used to expose confidential source data.

## Reproduce the repaired validation runs

Run these commands from the repository root after activating `.venv`:

```powershell
python -m experiments.project_validation
python -m experiments.independent_csv_xgboost_evaluation
python -m experiments.rule_based_100k_binary_evaluation
```

The commands write only to new repaired-output directories:

- `output/experiments/repaired_project_audit/` — all supplied datasets, ingestion quality, privacy-level processing, rule-based metrics and detector diagnostics.
- `output/experiments/repaired_csv_xgboost/` — independent XGBoost evaluation of the 100,000-record CSV using an episode-aware split. Ground-truth fields and identity features are excluded.
- `output/experiments/repaired_rule_based_100k/` — binary and multiclass rule-based evaluation of the 100,000-record CSV.

Existing `output/experiments/audit/` and earlier experiment directories are preserved. Original datasets are read-only inputs and are never overwritten.

## Tests

```powershell
python -m unittest discover -v
```

The repaired test suite covers 47 tests at the time of this documentation update. Use the command above for the authoritative result on the current checkout.

## Data flow and evaluation boundaries

`ARCHITECTURE_AND_DATA_FLOW.md` documents the full raw-input → ingestion → canonical-schema → privacy → detection → evaluation path. `SCHEMA_MAPPING_DOCUMENTATION.md` documents aliases, explicit mappings, provenance, ambiguity handling and quality diagnostics. `EVALUATION_METHODOLOGY.md` defines the binary and multiclass denominators, unsupported-category treatment, episode-aware XGBoost protocol and leakage exclusions.

Ground truth (`label`, `is_attack`, `attack_type`, `scenario`, `event_id`, and `episode_id`) is evaluation-only. The rule detector receives observable normalized event fields and reports detected, no-rule-match or insufficient-evidence outcomes. Generic attack labels remain generic; they are not relabeled as a supported specific category. Unknown explicit labels are retained as unknown attack ground truth rather than silently converted to benign.

The project validation run currently covers the supplied 1,100-record JSON file, 2-record sample CSV, 2-record sample syslog, 2-record sample XML, the 3,000-record security-events CSV, 2,000-record security-events JSONL, 3,000-record security-events syslog, 3,000-record security-events XML, and both 100,000-record developer-handoff files. The exact counts and warnings are saved in `output/experiments/repaired_project_audit/compatibility_and_pipeline_results.json`.

The 100,000-record ML run uses XGBoost only, seed 42, and an episode-aware 80/20 group split with zero episode overlap. It excludes target fields plus `actor_id`, `source_ip`, and `destination_ip` from the primary privacy-aware feature set. These supplied developer-handoff records are simulated/developer-handoff data and do not establish real-world performance.

## Limitations

- XGBoost execution requires installation of XGBoost and is not silently replaced by another model.
- Privacy metrics report exposure/generalization indicators and k-anonymity diagnostics; no differential-privacy guarantee is claimed.
- Syslog parsing supports the common RFC 3164 and RFC 5424 forms represented by the supplied data, not every vendor-specific dialect.
- Source-domain inference is conservative; records without defensible observable evidence remain `UNKNOWN` and are reported in diagnostics.
- Generic or unknown attack categories cannot be evaluated as one of the supported specific detector classes. Binary detection and multiclass category metrics are therefore reported separately.

## Remediation and investigation features

The final remediation adds recursive sensitive-key sanitization at direct L1-L3 privacy API boundaries, fail-closed XGBoost feature-policy and schema validation, XML record diagnostics, explicit RFC3164 year handling, SHA-256 source manifests, source verification, event-level provenance, XGBoost-native TreeSHAP explanations, and observable-only inferred event timelines.

```powershell
python -m experiments.explainability_audit
python -m experiments.public_dataset_compatibility
```

Explainability artifacts are written to `output/experiments/repaired_explainability/`. Public-dataset inspection artifacts are written to `output/experiments/public_dataset_compatibility/`. Public dataset evaluation remains pending until the datasets are obtained under their provider terms; no external results are fabricated.

## Research audit and corrected cross-level methodology

The preserved audit under `output/experiments/audit/` is the original leakage-aware evaluation. A follow-up correction is stored separately under `output/experiments/audit/corrected/`; it does not overwrite the original results.

The corrected cross-level evaluation uses a deterministic semantic action vocabulary for both training and test views, while all other categorical vocabularies are fitted on training data only. Unknown categories are counted and reported in `representation_diagnostics.json`. The supplied 100,000-record run reported zero unknown action/result categories and zero episode overlap for all three seeds. Target fields and identity fields remain excluded from the primary model.

The corrected run measures privacy with direct exposure, quasi-identifier equivalence classes, violating records and violating classes at k=3, plus per-attribute observed changes. These are empirical diagnostics, not differential privacy guarantees. L3 reduced quasi-identifier violating records from 79,169 at L2 to 141 in the corrected comparison; the corresponding violating equivalence classes were 65,647 and 82. The corrected cross-level F1 means were 0.9845 for L0-to-L1, 0.9768 for L0-to-L2, and 0.9768 for L0-to-L3. These values should be reported separately from the original cross-level values because the feature representation is intentionally different and scientifically comparable across privacy levels.

Plots from the corrected numerical reports are in `output/experiments/audit/plots/`. The primary privacy-aware results exclude `actor_id`, `source_ip`, and `destination_ip`; the identity-field ablation remains in the original audit directory. The supplied developer-handoff dataset is simulated and does not establish real-world performance.
