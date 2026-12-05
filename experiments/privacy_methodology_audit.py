"""Rigorous leakage, privacy, and utility audit for the supplied 100k dataset."""
import csv
import json
from pathlib import Path

import matplotlib.pyplot as plt
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit

from privacy_engine.evaluation import compare_privacy_levels
from threat_engine.ml import IDENTITY_FIELDS, evaluate_xgboost, load_jsonl, majority_baseline, privacy_levels


SEEDS = (42, 123, 2026)
BASE_EXCLUDED = {"scenario", "event_id", "episode_id", "label"}


def _privacy_records(frame):
    return [{"actor": row.get("actor_id"), "source_ip": row.get("source_ip"), "timestamp": row.get("timestamp"), "action": row.get("action"), "result": row.get("result"), "attack_type": row.get("label"), "resource_details": {}} for row in frame.to_dict("records")]


def _metric_row(condition, seed, metrics):
    row = {"condition": condition, "seed": seed}
    row.update({key: value for key, value in metrics.items() if key not in {"confusion_matrix", "feature_importance", "features"}})
    return row


def run(input_path="data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl", output_dir="output/experiments/audit"):
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    frame = load_jsonl(input_path)
    levels = privacy_levels(frame)
    privacy = compare_privacy_levels({level: _privacy_records(data) for level, data in levels.items()}, k=3)
    (out / "privacy_comparison.json").write_text(json.dumps(privacy, indent=2), encoding="utf-8")
    with (out / "privacy_comparison.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["level", "direct_identifier_exposure_records", "quasi_identifier_exposure_records", "suppression_rate", "information_loss", "utility_retention_indicator", "k_anonymity_violations"]
        writer = csv.DictWriter(handle, fieldnames=fields); writer.writeheader()
        for level, values in privacy.items():
            writer.writerow({"level": level, **{field: values.get(field, values.get("k_anonymity", {}).get("violations")) for field in fields[1:]}})

    evaluations = []
    importances = []
    ablations = []
    confusion = {}
    for seed in SEEDS:
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
        train_idx, test_idx = next(splitter.split(frame, frame["label"], groups=frame["episode_id"]))
        baseline = majority_baseline(frame, test_idx)
        evaluations.append(_metric_row("majority_baseline", seed, baseline))
        for level, data in levels.items():
            _, result = evaluate_xgboost(data, train_frame=data.iloc[train_idx], test_frame=data.iloc[test_idx], seed=seed, excluded_features=BASE_EXCLUDED | IDENTITY_FIELDS)
            evaluations.append(_metric_row(f"primary_{level}", seed, result)); confusion[f"primary_{level}_seed_{seed}"] = result["confusion_matrix"]
            importances.extend({"condition": f"primary_{level}", "seed": seed, **item} for item in result["feature_importance"])
        for level in ["L1", "L2", "L3"]:
            _, result = evaluate_xgboost(levels["L0"].iloc[train_idx], train_frame=levels["L0"].iloc[train_idx], test_frame=levels[level].iloc[test_idx], seed=seed, excluded_features=BASE_EXCLUDED | IDENTITY_FIELDS)
            evaluations.append(_metric_row(f"cross_L0_to_{level}", seed, result)); confusion[f"cross_L0_to_{level}_seed_{seed}"] = result["confusion_matrix"]
        if seed == SEEDS[0]:
            ablation_specs = {"with_identity_fields": BASE_EXCLUDED, "without_destination_port": BASE_EXCLUDED | IDENTITY_FIELDS | {"destination_port"}, "without_bytes_out": BASE_EXCLUDED | IDENTITY_FIELDS | {"bytes_out"}, "without_action": BASE_EXCLUDED | IDENTITY_FIELDS | {"action"}, "without_result": BASE_EXCLUDED | IDENTITY_FIELDS | {"result"}}
            for name, excluded in ablation_specs.items():
                _, result = evaluate_xgboost(levels["L0"].iloc[train_idx], train_frame=levels["L0"].iloc[train_idx], test_frame=levels["L0"].iloc[test_idx], seed=seed, excluded_features=excluded)
                ablations.append(_metric_row(name, seed, result)); confusion[f"ablation_{name}"] = result["confusion_matrix"]

    (out / "model_evaluations.json").write_text(json.dumps(evaluations, indent=2), encoding="utf-8")
    (out / "feature_importance.json").write_text(json.dumps(importances, indent=2), encoding="utf-8")
    (out / "feature_ablation.json").write_text(json.dumps(ablations, indent=2), encoding="utf-8")
    (out / "confusion_matrices.json").write_text(json.dumps(confusion, indent=2), encoding="utf-8")
    for name, rows in [("model_evaluations.csv", evaluations), ("feature_ablation.csv", ablations), ("feature_importance.csv", importances)]:
        if rows:
            with (out / name).open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=sorted({key for row in rows for key in row})); writer.writeheader(); writer.writerows(rows)

    eval_frame = pd.DataFrame(evaluations)
    primary = eval_frame[eval_frame["condition"].str.startswith("primary_")].groupby("condition", as_index=False)["f1"].agg(["mean", "std"]).reset_index()
    plt.figure(figsize=(8, 5)); plt.errorbar(primary["condition"], primary["mean"], yerr=primary["std"].fillna(0), marker="o", capsize=4); plt.ylabel("F1 (mean ± SD)"); plt.title("Primary privacy-aware XGBoost utility"); plt.xticks(rotation=20); plt.tight_layout(); plt.savefig(out / "privacy_utility_f1.png", dpi=150); plt.close()
    plt.figure(figsize=(8, 5)); plt.bar([level for level in privacy], [privacy[level]["information_loss"] for level in privacy]); plt.ylabel("Information loss indicator"); plt.title("Privacy transformation information loss"); plt.tight_layout(); plt.savefig(out / "privacy_information_loss.png", dpi=150); plt.close()
    return {"records": len(frame), "seeds": list(SEEDS), "privacy": privacy, "evaluations": evaluations, "ablations": ablations}


if __name__ == "__main__":
    result = run()
    print(json.dumps({"records": result["records"], "seeds": result["seeds"], "evaluation_rows": len(result["evaluations"]), "ablation_rows": len(result["ablations"])}, indent=2))
