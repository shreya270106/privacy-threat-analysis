"""Independent episode-aware XGBoost evaluation for the supplied CSV dataset.

This deliberately writes to a new output directory and reuses only the
project's existing XGBoost training/evaluation function.  The rule detector is
not involved.
"""

import csv
import json
from pathlib import Path

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from threat_engine.ml import IDENTITY_FIELDS, evaluate_xgboost, privacy_levels


DATASET = "data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.csv"
OUTPUT_DIR = "output/experiments/independent_csv_xgboost"
SEED = 42
BASE_EXCLUDED = {"scenario", "event_id", "episode_id", "label"}
PRIVACY_EXCLUDED = BASE_EXCLUDED | IDENTITY_FIELDS


def _rate_from_confusion(matrix):
    """Return binary attack detection rate and benign false-positive rate."""

    # Classes are sorted by evaluate_xgboost; for this dataset that is
    # ["attack", "normal"].
    true_attack, missed_attack = matrix[0]
    false_attack, true_benign = matrix[1]
    attack_total = true_attack + missed_attack
    benign_total = false_attack + true_benign
    return {
        "attack_detection_rate": true_attack / attack_total if attack_total else None,
        "false_positive_rate": false_attack / benign_total if benign_total else None,
    }


def run(input_path=DATASET, output_dir=OUTPUT_DIR, seed=SEED):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    frame = pd.read_csv(input_path)
    required = {"label", "episode_id"}
    missing = required - set(frame.columns)
    if missing:
        raise ValueError(f"Dataset is missing required columns: {sorted(missing)}")

    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
    train_idx, test_idx = next(
        splitter.split(frame, frame["label"], groups=frame["episode_id"])
    )
    train_groups = set(frame.iloc[train_idx]["episode_id"])
    test_groups = set(frame.iloc[test_idx]["episode_id"])
    overlap = train_groups & test_groups
    if overlap:
        raise AssertionError(f"Episode leakage detected: {sorted(overlap)[:5]}")

    levels = privacy_levels(frame)
    results = {
        "dataset": input_path,
        "records": len(frame),
        "model": "XGBoost",
        "training_function": "threat_engine.ml.evaluate_xgboost",
        "prediction_function": "XGBClassifier.predict/predict_proba inside evaluate_xgboost",
        "target": "label",
        "rule_based_detector_used": False,
        "seed": seed,
        "protocol": {
            "split_method": "GroupShuffleSplit",
            "group": "episode_id",
            "test_size": 0.2,
            "train_records": len(train_idx),
            "test_records": len(test_idx),
            "train_episode_count": len(train_groups),
            "test_episode_count": len(test_groups),
            "episode_overlap_count": len(overlap),
            "same_split_indices_for_all_levels": True,
            "label_excluded_from_features": True,
            "base_excluded_features": sorted(BASE_EXCLUDED),
            "privacy_excluded_features": sorted(PRIVACY_EXCLUDED),
        },
        "levels": {},
    }

    rows = []
    for level, data in levels.items():
        _, metrics = evaluate_xgboost(
            data,
            train_frame=data.iloc[train_idx],
            test_frame=data.iloc[test_idx],
            seed=seed,
            excluded_features=PRIVACY_EXCLUDED,
            shared_representation=True,
        )
        rates = _rate_from_confusion(metrics["confusion_matrix"])
        metrics.update(rates)
        metrics["train_episode_count"] = len(train_groups)
        metrics["test_episode_count"] = len(test_groups)
        metrics["episode_overlap_count"] = len(overlap)
        results["levels"][level] = metrics
        rows.append({
            "level": level,
            **{key: metrics.get(key) for key in [
                "accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc",
                "attack_detection_rate", "false_positive_rate",
            ]},
            "train_records": len(train_idx),
            "test_records": len(test_idx),
            "episode_overlap_count": len(overlap),
        })

    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with (out / "metrics.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    config = {
        "dataset": input_path,
        "output_dir": str(out),
        "seed": seed,
        "target": "label",
        "excluded_features": sorted(PRIVACY_EXCLUDED),
        "split": results["protocol"],
        "privacy_levels": ["L0", "L1", "L2", "L3"],
        "shared_representation": True,
        "rule_based_detector_used": False,
    }
    (out / "configuration.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
