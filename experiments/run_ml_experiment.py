"""Execute within-level and L0-to-protected-level XGBoost experiments."""
import json
from pathlib import Path
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit
from threat_engine.ml import load_jsonl, evaluate_xgboost, privacy_levels


def run(input_path="data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl", output_dir="output/experiments", seed=42):
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    frame = load_jsonl(input_path)
    levels = privacy_levels(frame)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=seed)
    train_idx, test_idx = next(splitter.split(frame, frame["label"], groups=frame["episode_id"]))
    results = {"seed": seed, "dataset": input_path, "records": len(frame), "split": {"method": "GroupShuffleSplit", "group": "episode_id", "train_records": len(train_idx), "test_records": len(test_idx)}, "within_level": {}, "cross_level": {}}
    for level, data in levels.items():
        _, results["within_level"][level] = evaluate_xgboost(data, train_frame=data.iloc[train_idx], test_frame=data.iloc[test_idx], seed=seed)
    for level in ["L1", "L2", "L3"]:
        _, results["cross_level"][f"L0_to_{level}"] = evaluate_xgboost(levels["L0"].iloc[train_idx], train_frame=levels["L0"].iloc[train_idx], test_frame=levels[level].iloc[test_idx], seed=seed)
    (out / "xgboost_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
