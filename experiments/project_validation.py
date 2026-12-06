"""Run a reproducible compatibility and end-to-end validation over all inputs."""

import gc
import json
from pathlib import Path

from privacy_engine.evaluation import compare_privacy_levels, privacy_metrics
from privacy_engine.privacy_engine import PrivacyEngine, privacy_transformation_metadata
from threat_engine.detector import detect_attack, detect_event
from threat_engine.metrics import evaluate_binary_predictions, evaluate_predictions
from universal_ingestion.ingestion_engine import UniversalIngestionEngine


DATASETS = [
    "data/raw_logs.json", "data/sample_logs.csv", "data/sample_syslog.log",
    "data/sample_logs.xml", "data/security_events.csv",
    "data/security_events.jsonl", "data/security_events.log",
    "data/security_events.xml", "data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.csv",
    "data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl",
]
OUTPUT_DIR = "output/experiments/repaired_project_audit"


def run(dataset_paths=DATASETS, output_dir=OUTPUT_DIR):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    engine = UniversalIngestionEngine()
    results = {"datasets": {}, "detector": "rule_based", "privacy_levels": ["L0", "L1", "L2", "L3"]}

    for path in dataset_paths:
        report = engine.ingest_detailed(path, strict=False)
        safe = [PrivacyEngine.sanitize_record(record.to_dict(False)) for record in report.records]
        privacy_engine = PrivacyEngine("project-validation-key")
        levels = {}
        for level, fn in {
            "L0": privacy_engine.apply_l0,
            "L1": privacy_engine.apply_l1,
            "L2": privacy_engine.apply_l2,
            "L3": privacy_engine.apply_l3,
        }.items():
            protected = fn(safe)
            predictions = [detect_attack(record) for record in protected]
            binary = evaluate_binary_predictions(protected, predictions)
            multiclass = evaluate_predictions(protected, predictions)
            statuses = [detect_event(record)["status"] for record in protected]
            levels[level] = {
                "privacy_transformation": privacy_transformation_metadata(level),
                "privacy": privacy_metrics(protected, level),
                "binary": binary,
                "multiclass": multiclass,
                "detector_status_counts": {status: statuses.count(status) for status in sorted(set(statuses))},
            }
            del protected, predictions
            gc.collect()
        results["datasets"][path] = {
            "ingestion": {
                "source_format": report.source_format,
                "valid_count": report.valid_count,
                "invalid_count": report.invalid_count,
                "errors": report.errors,
                "warnings": report.warnings,
                "mapping_ambiguities": report.mapping_ambiguities,
                "missing_or_invalid_fields": report.missing_or_invalid_fields,
                "unknown_fields": report.unknown_fields,
                "unknown_domain_count": report.unknown_domain_count,
                "field_mapping": report.field_mapping,
                "evidence_manifest": report.evidence_manifest,
                "first_source_reference": report.records[0].source_reference if report.records else None,
            },
            "levels": levels,
        }
        del safe, report
        gc.collect()

    (out / "compatibility_and_pipeline_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (out / "configuration.json").write_text(json.dumps({"datasets": list(dataset_paths), "detector": "rule_based", "privacy_key_scope": "validation-only", "ground_truth_used_as_detector_input": False}, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    result = run()
    print(json.dumps({path: values["ingestion"]["valid_count"] for path, values in result["datasets"].items()}, indent=2))
