"""Research-quality follow-up audit.

This script writes only to output/experiments/audit/corrected and
output/experiments/audit/plots. It never overwrites the completed audit.
"""
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import numpy as np
from sklearn.metrics import ConfusionMatrixDisplay
from sklearn.model_selection import GroupShuffleSplit

from privacy_engine.evaluation import compare_privacy_levels
from threat_engine.ml import IDENTITY_FIELDS, evaluate_xgboost, load_jsonl, majority_baseline, privacy_levels


SEEDS = (42, 123, 2026)
BASE_EXCLUDED = {"scenario", "event_id", "episode_id", "label"}


def privacy_records(frame):
    return [{
        "actor": row.get("actor_id"), "source_ip": row.get("source_ip"),
        "destination_ip": row.get("destination_ip"), "timestamp": row.get("timestamp"),
        "action": row.get("action"), "result": row.get("result"),
        "attack_type": row.get("label"), "resource_details": {},
    } for row in frame.to_dict("records")]


def metric_row(condition, seed, result):
    return {key: value for key, value in {"condition": condition, "seed": seed, **result}.items()
            if key not in {"confusion_matrix", "feature_importance", "features"}}


def save_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=sorted({key for row in rows for key in row}))
        writer.writeheader()
        writer.writerows(rows)


def plot_confusion(path, matrix, labels, title):
    fig, ax = plt.subplots(figsize=(5, 4))
    ConfusionMatrixDisplay(np.asarray(matrix), display_labels=labels).plot(ax=ax, cmap="Blues", colorbar=False)
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def run(input_path="data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl", audit_dir="output/experiments/audit"):
    root = Path(audit_dir)
    out = root / "corrected"
    plots = root / "plots"
    out.mkdir(parents=True, exist_ok=True)
    plots.mkdir(parents=True, exist_ok=True)
    frame = load_jsonl(input_path)
    levels = privacy_levels(frame)
    privacy = compare_privacy_levels({name: privacy_records(data) for name, data in levels.items()}, k=3)
    (out / "privacy_comparison_corrected.json").write_text(json.dumps(privacy, indent=2), encoding="utf-8")
    save_csv(out / "privacy_comparison_corrected.csv", [
        {"level": name, "direct_identifier_exposure_records": value["direct_identifier_exposure_records"],
         "quasi_identifier_exposure_records": value["quasi_identifier_exposure_records"],
         "violating_equivalence_classes": value["k_anonymity"]["violating_equivalence_classes"],
         "equivalence_classes": value["k_anonymity"]["equivalence_classes"],
         "missing_quasi_values": value["k_anonymity"]["missing_values_in_quasi_identifiers"],
         "suppression_rate": value["granular_information_loss"]["suppression_rate"],
         "information_loss": value["information_loss"],
         "timestamp_generalization_records": value["granular_information_loss"]["timestamp_generalization_records"],
         "ip_network_generalization_records": value["granular_information_loss"]["ip_network_generalization_records"],
         "categorical_generalization_records": value["granular_information_loss"]["categorical_generalization_records"]}
        for name, value in privacy.items()
    ])

    old_rows = json.loads((root / "model_evaluations.json").read_text(encoding="utf-8"))
    old_cross = {(row["condition"], row["seed"]): row for row in old_rows if row["condition"].startswith("cross_")}
    corrected = []
    confusion = {}
    unknown = []
    episode_checks = []
    for seed in SEEDS:
        splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
        train_idx, test_idx = next(splitter.split(frame, frame["label"], groups=frame["episode_id"]))
        train_groups = set(frame.iloc[train_idx]["episode_id"])
        test_groups = set(frame.iloc[test_idx]["episode_id"])
        episode_checks.append({"seed": seed, "train_records": len(train_idx), "test_records": len(test_idx), "train_episodes": len(train_groups), "test_episodes": len(test_groups), "overlap": len(train_groups & test_groups)})
        for level in ("L1", "L2", "L3"):
            _, result = evaluate_xgboost(levels["L0"], train_frame=levels["L0"].iloc[train_idx], test_frame=levels[level].iloc[test_idx], seed=seed, excluded_features=BASE_EXCLUDED | IDENTITY_FIELDS, shared_representation=True)
            condition = f"corrected_cross_L0_to_{level}"
            corrected.append(metric_row(condition, seed, result))
            confusion[f"{condition}_seed_{seed}"] = {"matrix": result["confusion_matrix"], "classes": result["classes"]}
            unknown.append({"condition": condition, "seed": seed, "unknown_categories": result["unknown_categories"], "representation": result["representation"]})
    for row in corrected:
        old = old_cross[(row["condition"].replace("corrected_", ""), row["seed"])]
        row["old_f1"] = old["f1"]
        row["f1_difference_corrected_minus_old"] = row["f1"] - old["f1"]
        row["old_accuracy"] = old["accuracy"]
        row["accuracy_difference_corrected_minus_old"] = row["accuracy"] - old["accuracy"]
    (out / "corrected_cross_level_evaluations.json").write_text(json.dumps(corrected, indent=2), encoding="utf-8")
    save_csv(out / "corrected_cross_level_evaluations.csv", corrected)
    (out / "representation_diagnostics.json").write_text(json.dumps({"feature_representation": "shared deterministic semantic action vocabulary; train-only vocabulary for other categoricals", "unknown_categories": unknown, "episode_separation": episode_checks, "excluded_features": sorted(BASE_EXCLUDED | IDENTITY_FIELDS)}, indent=2), encoding="utf-8")
    (out / "corrected_confusion_matrices.json").write_text(json.dumps(confusion, indent=2), encoding="utf-8")

    # Required plots, generated only from saved numerical results.
    levels_order = ["L0", "L1", "L2", "L3"]
    direct = [privacy[name]["direct_identifier_exposure_records"] for name in levels_order]
    quasi = [privacy[name]["quasi_identifier_exposure_records"] for name in levels_order]
    fig, ax = plt.subplots(figsize=(7, 4)); ax.plot(levels_order, direct, marker="o", label="Direct exposure"); ax.plot(levels_order, quasi, marker="o", label="Quasi exposure"); ax.set_ylabel("Records"); ax.set_title("Privacy exposure by level"); ax.legend(); fig.tight_layout(); fig.savefig(plots / "privacy_comparison.png", dpi=160); plt.close(fig)

    primary = json.loads((root / "model_evaluations.json").read_text(encoding="utf-8"))
    pdf = pd.DataFrame([row for row in primary if row["condition"].startswith("primary_")])
    means = pdf.groupby("condition")["f1"].mean().reindex([f"primary_{x}" for x in levels_order])
    fig, ax = plt.subplots(figsize=(7, 4)); ax.bar(levels_order, means.values); ax.set_ylabel("Mean F1"); ax.set_title("Within-level detection performance"); fig.tight_layout(); fig.savefig(plots / "detection_performance_levels.png", dpi=160); plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 4)); ax.plot(levels_order, [privacy[x]["granular_information_loss"]["suppression_rate"] for x in levels_order], marker="o", label="Suppression rate"); ax.plot(levels_order, [privacy[x]["information_loss"] for x in levels_order], marker="o", label="Observed attribute change rate"); ax.plot(levels_order, means.values, marker="o", label="Mean F1"); ax.set_ylabel("Value"); ax.set_title("Privacy-versus-utility indicators"); ax.legend(); fig.tight_layout(); fig.savefig(plots / "privacy_versus_utility.png", dpi=160); plt.close(fig)

    cdf = pd.DataFrame(corrected)
    fig, ax = plt.subplots(figsize=(7, 4));
    for level in ("L1", "L2", "L3"):
        values = cdf[cdf["condition"] == f"corrected_cross_L0_to_{level}"]["f1"]
        ax.plot([level], [values.mean()], marker="o", label=f"L0 → {level}")
    ax.set_ylabel("Mean F1"); ax.set_title("Corrected cross-level performance"); ax.legend(); fig.tight_layout(); fig.savefig(plots / "cross_level_performance.png", dpi=160); plt.close(fig)

    fi = pd.read_csv(root / "feature_importance.csv")
    fi = fi[fi["condition"].str.startswith("primary_")].groupby("feature", as_index=False)["importance"].mean().sort_values("importance", ascending=False)
    fig, ax = plt.subplots(figsize=(7, 4)); ax.barh(fi["feature"].iloc[:10][::-1], fi["importance"].iloc[:10][::-1]); ax.set_xlabel("Mean importance"); ax.set_title("Primary-model feature importance"); fig.tight_layout(); fig.savefig(plots / "feature_importance.png", dpi=160); plt.close(fig)

    for key, value in confusion.items():
        plot_confusion(plots / f"{key}.png", value["matrix"], value["classes"], key)
    return {"records": len(frame), "corrected_rows": len(corrected), "plots": sorted(path.name for path in plots.glob("*.png"))}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
