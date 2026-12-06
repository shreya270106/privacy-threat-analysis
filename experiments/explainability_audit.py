"""Reproducible XGBoost-native TreeSHAP audit for the 100K benchmark."""

import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from threat_engine.ml import (
    DEFAULT_EXCLUDED,
    IDENTITY_FIELDS,
    evaluate_xgboost,
    explain_xgboost_model,
    privacy_levels,
)


DATASET = "data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.csv"
OUTPUT_DIR = "output/experiments/repaired_explainability"
SEED = 42


def run(input_path=DATASET, output_dir=OUTPUT_DIR, seed=SEED):
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    frame = pd.read_csv(input_path)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
    train_idx, test_idx = next(splitter.split(frame, frame["label"], groups=frame["episode_id"]))
    train_groups = set(frame.iloc[train_idx]["episode_id"])
    test_groups = set(frame.iloc[test_idx]["episode_id"])
    if train_groups & test_groups:
        raise AssertionError("Episode overlap detected")

    excluded = set(DEFAULT_EXCLUDED) | set(IDENTITY_FIELDS)
    results = {
        "dataset": input_path,
        "model": "XGBoost",
        "explanation_method": "XGBoost TreeSHAP prediction contributions",
        "causal_claim": False,
        "seed": seed,
        "split": {
            "method": "GroupShuffleSplit",
            "group": "episode_id",
            "test_size": 0.2,
            "train_records": len(train_idx),
            "test_records": len(test_idx),
            "episode_overlap_count": len(train_groups & test_groups),
        },
        "excluded_features": sorted(excluded),
        "levels": {},
    }
    rows = []
    for level, data in privacy_levels(frame).items():
        train = data.iloc[train_idx]
        test = data.iloc[test_idx]
        model, metrics = evaluate_xgboost(
            data,
            train_frame=train,
            test_frame=test,
            seed=seed,
            excluded_features=excluded,
            shared_representation=True,
        )
        explanation = explain_xgboost_model(
            model,
            train,
            test,
            excluded_features=excluded,
            shared_representation=True,
        )
        results["levels"][level] = {"metrics": metrics, "explanation": explanation}
        rows.extend(
            {"level": level, **item}
            for item in explanation["global_importance"]
        )
        figure = plt.figure(figsize=(8, 4.5))
        top = explanation["global_importance"][:10][::-1]
        plt.barh([item["feature"] for item in top], [item["mean_abs_contribution"] for item in top])
        plt.xlabel("Mean absolute TreeSHAP contribution")
        plt.ylabel("Permitted feature")
        plt.title(f"XGBoost global explanation — {level}")
        plt.tight_layout()
        figure.savefig(output / f"feature_importance_{level}.png", dpi=160)
        plt.close(figure)

    (output / "explainability_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with (output / "global_feature_importance.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["level", "feature", "mean_abs_contribution"])
        writer.writeheader()
        writer.writerows(rows)
    (output / "configuration.json").write_text(json.dumps({
        "dataset": input_path,
        "seed": seed,
        "excluded_features": sorted(excluded),
        "split": results["split"],
        "representation": "shared_semantic_action_vocabulary",
        "method": "XGBoost TreeSHAP prediction contributions",
    }, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
