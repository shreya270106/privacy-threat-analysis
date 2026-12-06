"""Streamlit demonstration dashboard for the privacy-preserving log pipeline."""
from pathlib import Path
import json
import tempfile

import streamlit as st
from universal_ingestion.ingestion_engine import UniversalIngestionEngine
from universal_ingestion.privacy_pipeline import IngestionPrivacyPipeline
from privacy_engine.evaluation import compare_privacy_levels, privacy_metrics
from privacy_engine.privacy_engine import privacy_transformation_metadata
from threat_engine.detector import detect_attack, detect_event
from threat_engine.metrics import evaluate_binary_predictions, evaluate_predictions
from threat_engine.correlation import correlate_events
from evidence_integrity import verify_source_manifest

st.set_page_config(page_title="Privacy-Preserving Log Monitor", layout="wide")
st.title("Privacy-Preserving Log Monitoring")
st.caption("Threat detection uses the rule-based detector. XGBoost evaluation is run separately in the experiment pipeline.")
uploaded = st.file_uploader("Upload a JSON, JSONL, CSV, XML, or Syslog file")
if uploaded:
    suffix = Path(uploaded.name).suffix or ".log"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(uploaded.getbuffer()); path = tmp.name
    engine = UniversalIngestionEngine(); report = engine.ingest_detailed(path)
    st.metric("Valid records", report.valid_count); st.metric("Invalid records", report.invalid_count)
    if report.errors: st.warning("; ".join(report.errors))
    st.json({
        "source_format": report.source_format,
        "field_mapping": report.field_mapping,
        "mapping_ambiguities": report.mapping_ambiguities,
        "quality_warnings": report.warnings,
        "missing_or_invalid_fields": report.missing_or_invalid_fields,
        "unknown_fields": report.unknown_fields,
        "unknown_domain_count": report.unknown_domain_count,
    })
    st.subheader("Evidence integrity")
    st.json({
        "source_manifest": report.evidence_manifest,
        "verification": verify_source_manifest(report.evidence_manifest),
    })
    st.download_button(
        "Download source manifest",
        json.dumps(report.evidence_manifest, indent=2),
        file_name="source_manifest.json",
        mime="application/json",
    )
    levels = IngestionPrivacyPipeline().process_normalized(report.records)
    level = st.selectbox("Privacy level", list(levels), index=1)
    if level == "L0": st.warning("L0 is normalized but unprotected. Do not expose it outside a trusted environment.")
    records = levels[level]
    level_manifest = dict(report.evidence_manifest)
    level_manifest["privacy_transformation"] = privacy_transformation_metadata(level)
    st.caption(f"Applied transformation sequence: {', '.join(level_manifest['privacy_transformation']['transformations'])}")
    st.download_button(
        "Download processing manifest",
        json.dumps(level_manifest, indent=2),
        file_name=f"{level}_processing_manifest.json",
        mime="application/json",
    )
    st.subheader("Privacy transformation comparison")
    privacy_levels_metrics = compare_privacy_levels(levels)
    privacy_comparison = [
        {
            "level": privacy_level,
            "records": privacy_levels_metrics[privacy_level].get("records", 0),
            "direct_identifier_exposure_records": privacy_levels_metrics[privacy_level].get("direct_identifier_exposure_records", 0),
            "suppression_rate": privacy_levels_metrics[privacy_level].get("suppression_rate", 0.0),
            "information_loss": privacy_levels_metrics[privacy_level].get("information_loss", 0.0),
        }
        for privacy_level in levels
    ]
    st.dataframe(privacy_comparison, width="stretch", alt="Privacy protection comparison by level")
    st.json(privacy_metrics(records, level))
    predictions = [detect_attack(record) for record in records]
    st.subheader("Binary detection metrics")
    st.json(evaluate_binary_predictions(records, predictions))
    st.subheader("Multiclass category metrics")
    st.json(evaluate_predictions(records, predictions))
    st.subheader("XGBoost detection and explainable AI")
    st.info(
        "The current upload is evaluated by the rule-based detector. "
        "XGBoost and TreeSHAP results are generated only by the separate, "
        "episode-aware experiment workflow when a compatible labeled training "
        "dataset and model configuration are available. No saved benchmark "
        "results are substituted for this upload."
    )
    diagnostics = [detect_event(record) for record in records]
    st.json({"detector_status_counts": {
        status: sum(item["status"] == status for item in diagnostics)
        for status in sorted({item["status"] for item in diagnostics})
    }})
    st.subheader("Investigation timeline")
    correlation_window = st.number_input(
        "Correlation time window (seconds)",
        min_value=0,
        max_value=86400,
        value=300,
        step=60,
    )
    incidents = correlate_events(records, time_window_seconds=int(correlation_window))
    st.caption("Correlated sequences are inferred relationships, not confirmed attacks or ground truth.")
    st.metric("Inferred incident groups", len(incidents))
    timeline_rows = [
        {
            "incident_id": incident["incident_id"],
            "event_count": incident["event_count"],
            "start_timestamp": incident["start_timestamp"],
            "end_timestamp": incident["end_timestamp"],
            "inference_disclaimer": incident["inference_disclaimer"],
        }
        for incident in incidents
    ]
    st.dataframe(timeline_rows[:200], width="stretch", alt="Inferred event-correlation timelines")
    st.download_button(
        "Download investigation timelines",
        json.dumps(incidents, indent=2),
        file_name="investigation_timelines.json",
        mime="application/json",
    )
    investigation_report = {
        "source_manifest": level_manifest,
        "privacy_level": level,
        "privacy_metrics": privacy_metrics(records, level),
        "binary_metrics": evaluate_binary_predictions(records, predictions),
        "multiclass_metrics": evaluate_predictions(records, predictions),
        "inferred_timelines": incidents,
        "inference_disclaimer": "Timelines are inferred correlations, not confirmed attacks.",
    }
    st.download_button(
        "Download investigation report",
        json.dumps(investigation_report, indent=2),
        file_name="investigation_report.json",
        mime="application/json",
    )
    st.dataframe(records[:200], width="stretch", alt="Protected normalized records")
    st.download_button("Download protected records", json.dumps(records, indent=2), file_name=f"{level}.json", mime="application/json")
    Path(path).unlink(missing_ok=True)
