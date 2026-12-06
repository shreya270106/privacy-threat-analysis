"""Binary and multiclass rule-detector evaluation for the 100K CSV dataset."""

import csv
import json
from pathlib import Path

import pandas as pd

from privacy_engine.privacy_engine import PrivacyEngine
from threat_engine.detector import detect_attack
from threat_engine.metrics import evaluate_binary_predictions, evaluate_predictions
from universal_ingestion.ingestion_engine import UniversalIngestionEngine


DATASET = "data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.csv"
OUTPUT_DIR = "output/experiments/rule_based_100k_binary"


def run(input_path=DATASET, output_dir=OUTPUT_DIR):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    source = pd.read_csv(input_path)
    if "label" not in source:
        raise ValueError("The source dataset must contain label for evaluation only.")
    source_flags = source["label"].astype(str).str.lower().eq("attack").tolist()

    normalized = UniversalIngestionEngine().ingest(input_path)
    if len(normalized) != len(source_flags):
        raise AssertionError("Source labels and normalized records are misaligned.")

    safe_logs = [
        PrivacyEngine.sanitize_record(record.to_dict(include_raw=False))
        for record in normalized
    ]
    privacy = PrivacyEngine("rule-evaluation-key")
    level_functions = {
        "L0": privacy.apply_l0,
        "L1": privacy.apply_l1,
        "L2": privacy.apply_l2,
        "L3": privacy.apply_l3,
    }

    results = {
        "dataset": input_path,
        "records": len(source),
        "detector": "rule_based",
        "detector_function": "threat_engine.detector.detect_attack",
        "ground_truth_source": "CSV label, evaluation only",
        "ground_truth_used_as_detector_input": False,
        "detector_forbidden_fields": [
            "label", "scenario", "episode_id", "event_id", "attack_type", "is_attack"
        ],
        "levels": {},
    }
    rows = []

    for level, transform in level_functions.items():
        records = transform(safe_logs)
        predictions = [detect_attack(record) for record in records]
        binary = evaluate_binary_predictions(source_flags, predictions)
        multiclass = evaluate_predictions(records, predictions)
        results["levels"][level] = {
            "binary": binary,
            "multiclass": multiclass,
        }
        rows.append({
            "level": level,
            **{key: binary[key] for key in [
                "true_positive", "true_negative", "false_positive", "false_negative",
                "precision", "recall", "f1", "accuracy", "specificity",
                "false_positive_rate",
            ]},
            "multiclass_accuracy": multiclass["accuracy"],
            "multiclass_correct_predictions": multiclass["correct_predictions"],
            "multiclass_detected_attacks": multiclass["detected_attacks"],
            "multiclass_attack_detection_rate": multiclass["attack_detection_rate"],
        })

    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with (out / "metrics.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (out / "configuration.json").write_text(json.dumps({
        "dataset": input_path,
        "detector": "rule_based",
        "privacy_levels": ["L0", "L1", "L2", "L3"],
        "binary_prediction_mapping": {"NONE": "normal", "non_NONE": "attack"},
        "ground_truth_mapping": {"label=normal": "normal", "label=attack": "attack"},
        "ground_truth_used_as_detector_input": False,
        "preserved_multiclass_evaluation": True,
    }, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
