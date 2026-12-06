"""Run reproducible privacy/rule/ML experiments; outputs are generated under output/experiments."""
import csv, json
from pathlib import Path
from universal_ingestion.privacy_pipeline import IngestionPrivacyPipeline
from privacy_engine.evaluation import privacy_metrics
from threat_engine.detector import detect_attack
from threat_engine.metrics import evaluate_predictions


def run(input_path="data/raw_logs.json", output_dir="output/experiments"):
    out = Path(output_dir); out.mkdir(parents=True, exist_ok=True)
    results = []
    levels = IngestionPrivacyPipeline().process_file(input_path)
    for level, records in levels.items():
        predictions = [detect_attack(record) for record in records]
        threat = evaluate_predictions(records, predictions)
        results.append({"level": level, "privacy": privacy_metrics(records, level), "rule_based": threat})
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    with (out / "results.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle); writer.writerow(["level", "records", "identifier_exposure", "rule_accuracy", "rule_detection_rate"])
        for item in results:
            writer.writerow([item["level"], item["privacy"]["records"], item["privacy"]["identifier_exposure"], item["rule_based"]["accuracy"], item["rule_based"]["attack_detection_rate"]])
    return results


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
