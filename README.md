# Privacy-Preserving Log Monitoring and Security-Privacy Tradeoff

SIH 2026 Problem Statement 26156 — Universal Log Pre-processing Framework.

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

## Run

```powershell
streamlit run app.py
python -m experiments.run_experiment
python -m experiments.run_ml_experiment
python -m threat_engine.threat_engine
```

Generated experiment files are written under `output/experiments`, including `results.json`, `results.csv`, and `xgboost_results.json`; original input datasets are never overwritten. The validated ML run uses 100,000 records, seed 42, and an episode-aware 80/20 group split.

## Tests

```powershell
python -m unittest discover -v
```

The XGBoost experiment excludes `scenario`, `event_id`, and `episode_id` from model features and uses `episode_id` for group-aware splitting. Supplied datasets are simulated/developer-handoff data and do not establish real-world performance.

## Limitations

- XGBoost execution requires installation of XGBoost and is not silently replaced by another model.
- Privacy metrics report exposure/generalization indicators and k-anonymity diagnostics; no differential-privacy guarantee is claimed.
- Syslog parsing supports the common RFC 3164 and RFC 5424 forms represented by the supplied data, not every vendor-specific dialect.

## Research audit and corrected cross-level methodology

The preserved audit under `output/experiments/audit/` is the original leakage-aware evaluation. A follow-up correction is stored separately under `output/experiments/audit/corrected/`; it does not overwrite the original results.

The corrected cross-level evaluation uses a deterministic semantic action vocabulary for both training and test views, while all other categorical vocabularies are fitted on training data only. Unknown categories are counted and reported in `representation_diagnostics.json`. The supplied 100,000-record run reported zero unknown action/result categories and zero episode overlap for all three seeds. Target fields and identity fields remain excluded from the primary model.

The corrected run measures privacy with direct exposure, quasi-identifier equivalence classes, violating records and violating classes at k=3, plus per-attribute observed changes. These are empirical diagnostics, not differential privacy guarantees. L3 reduced quasi-identifier violating records from 79,169 at L2 to 141 in the corrected comparison; the corresponding violating equivalence classes were 65,647 and 82. The corrected cross-level F1 means were 0.9845 for L0-to-L1, 0.9768 for L0-to-L2, and 0.9768 for L0-to-L3. These values should be reported separately from the original cross-level values because the feature representation is intentionally different and scientifically comparable across privacy levels.

Plots from the corrected numerical reports are in `output/experiments/audit/plots/`. The primary privacy-aware results exclude `actor_id`, `source_ip`, and `destination_ip`; the identity-field ablation remains in the original audit directory. The supplied developer-handoff dataset is simulated and does not establish real-world performance.
