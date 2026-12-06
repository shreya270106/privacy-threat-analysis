"""Inspect local public-dataset files without downloading or fabricating results."""

import json
from pathlib import Path

import pandas as pd


PUBLIC_DATASET_CONFIGS = {
    "CICIDS2017": {
        "official_source": "https://www.unb.ca/cic/datasets/ids-2017.html",
        "terms_note": "Use the provider's current terms and attribution requirements; no license text is assumed here.",
        "label_mappings": {
            "BENIGN": "normal",
            "attack": "attack",
        },
        "field_aliases": {
            "event_id": ["Flow ID"],
            "timestamp": ["Timestamp"],
            "source_ip": ["Source IP"],
            "destination_ip": ["Destination IP"],
            "source_port": ["Source Port"],
            "destination_port": ["Destination Port"],
            "protocol": ["Protocol"],
            "label": ["Label"],
        },
        "identifier_exclusions": ["Flow ID", "Source IP", "Destination IP"],
        "split_policy": "time-aware or flow/session-aware split; random row split is not sufficient",
    },
    "UNSW-NB15": {
        "official_source": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
        "terms_note": "Official page grants academic research use with required citation; commercial use requires agreement with the authors.",
        "label_mappings": {
            "0": "normal",
            "1": "attack",
        },
        "category_field": "attack_cat",
        "field_aliases": {
            "event_id": ["id"],
            "timestamp": ["Stime"],
            "source_ip": ["srcip"],
            "destination_ip": ["dstip"],
            "source_port": ["sport"],
            "destination_port": ["dsport"],
            "protocol": ["proto"],
            "label": ["label"],
        },
        "identifier_exclusions": ["id", "srcip", "dstip"],
        "split_policy": "use the provider partition where available, otherwise time/session-aware split",
    },
}


def inspect_dataset(path: str | Path, dataset_name: str) -> dict:
    """Return a compatibility report for a local CSV, without evaluation."""
    if dataset_name not in PUBLIC_DATASET_CONFIGS:
        raise ValueError(f"Unsupported public dataset configuration: {dataset_name}")
    source = Path(path)
    config = PUBLIC_DATASET_CONFIGS[dataset_name]
    if not source.exists():
        return {
            "dataset": dataset_name,
            "path": str(source),
            "available": False,
            "evaluation_status": "pending_dataset_not_available_locally",
            "configuration": config,
        }
    frame = pd.read_csv(source, nrows=1000)
    columns = list(frame.columns)
    normalized = {str(column).strip().lower(): column for column in columns}
    detected = {}
    missing = []
    for canonical, aliases in config["field_aliases"].items():
        matches = [alias for alias in aliases if str(alias).strip().lower() in normalized]
        if len(matches) == 1:
            detected[canonical] = normalized[matches[0].strip().lower()]
        elif not matches:
            missing.append(canonical)
    label_column = detected.get("label")
    labels = sorted(str(value) for value in frame[label_column].dropna().unique()) if label_column else []
    return {
        "dataset": dataset_name,
        "path": str(source),
        "available": True,
        "sample_records_inspected": len(frame),
        "columns": columns,
        "detected_mapping": detected,
        "missing_canonical_fields_in_sample": missing,
        "observed_labels_in_sample": labels,
        "label_mapping_configuration": config["label_mappings"],
        "evaluation_status": "adapter_ready_evaluation_not_run",
        "configuration": config,
    }


def run(paths=None, output_dir="output/experiments/public_dataset_compatibility"):
    paths = paths or {name: f"data/public/{name}.csv" for name in PUBLIC_DATASET_CONFIGS}
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    reports = [inspect_dataset(path, name) for name, path in paths.items()]
    result = {"reports": reports, "external_evaluation_performed": False}
    (output / "compatibility_results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
