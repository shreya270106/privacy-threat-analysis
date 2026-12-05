"""Streamlit demonstration dashboard for the privacy-preserving log pipeline."""
from pathlib import Path
import json
import tempfile

import streamlit as st
from universal_ingestion.ingestion_engine import UniversalIngestionEngine
from universal_ingestion.privacy_pipeline import IngestionPrivacyPipeline
from privacy_engine.evaluation import privacy_metrics
from threat_engine.detector import detect_attack
from threat_engine.metrics import evaluate_predictions

st.set_page_config(page_title="Privacy-Preserving Log Monitor", layout="wide")
st.title("Privacy-Preserving Log Monitoring")
uploaded = st.file_uploader("Upload a JSON, JSONL, CSV, XML, or Syslog file")
if uploaded:
    suffix = Path(uploaded.name).suffix or ".log"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(uploaded.getbuffer()); path = tmp.name
    engine = UniversalIngestionEngine(); report = engine.ingest_detailed(path)
    st.metric("Valid records", report.valid_count); st.metric("Invalid records", report.invalid_count)
    if report.errors: st.warning("; ".join(report.errors))
    levels = IngestionPrivacyPipeline().process_file(path)
    level = st.selectbox("Privacy level", list(levels), index=1)
    if level == "L0": st.warning("L0 is normalized but unprotected. Do not expose it outside a trusted environment.")
    records = levels[level]
    st.json(privacy_metrics(records, level))
    predictions = [detect_attack(record) for record in records]
    st.json(evaluate_predictions(records, predictions))
    st.dataframe(records[:200], width="stretch")
    st.download_button("Download protected records", json.dumps(records, indent=2), file_name=f"{level}.json", mime="application/json")
