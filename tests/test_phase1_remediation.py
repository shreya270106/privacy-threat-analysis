import json
import tempfile
import unittest
from pathlib import Path

from privacy_engine.privacy_engine import PrivacyEngine
from threat_engine.ml import evaluate_xgboost, validate_feature_policy, validate_feature_schema
from universal_ingestion.adapters.syslog_adapter import SyslogAdapter
from universal_ingestion.ingestion_engine import UniversalIngestionEngine
from evidence_integrity import verify_source_manifest
from threat_engine.correlation import correlate_events
from experiments.public_dataset_compatibility import inspect_dataset


class Phase1RemediationTests(unittest.TestCase):
    def _temp_file(self, suffix, content):
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8")
        handle.write(content)
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink(missing_ok=True))
        return handle.name

    def test_direct_privacy_levels_remove_nested_sensitive_keys(self):
        source = [{
            "actor": "alice",
            "source_ip": "192.0.2.1",
            "destination_ip": "198.51.100.1",
            "timestamp": "2026-01-01T00:00:00Z",
            "action": "LOGIN",
            "result": "SUCCESS",
            "attack_type": "NONE",
            "resource_details": {
                "safe": "kept",
                "nested": [{"password": "pw", "access_token": "token", "safe": 1}],
                "credentials": {"username": "alice", "secret": "value"},
            },
            "additional_attributes": {"refresh_token": "refresh", "safe": "kept"},
        }]
        engine = PrivacyEngine("phase1-key")
        for transform in (engine.apply_l1, engine.apply_l2, engine.apply_l3):
            protected = transform(source)[0]
            rendered = json.dumps(protected).lower()
            for sensitive_key in ("password", "access_token", "credentials", "secret", "refresh_token"):
                self.assertNotIn(f'"{sensitive_key}"', rendered)
            self.assertEqual(protected["resource_details"]["safe"], "kept")
            self.assertEqual(protected["additional_attributes"]["safe"], "kept")
        self.assertEqual(source[0]["resource_details"]["nested"][0]["password"], "pw")

    def test_forbidden_feature_policy_fails_closed(self):
        import pandas as pd

        frame = pd.DataFrame({"label": ["normal"], "episode_id": ["e1"], "action": ["LOGIN"]})
        with self.assertRaises(ValueError):
            validate_feature_policy(frame, excluded_features={"label"})
        self.assertTrue(validate_feature_policy(frame))
        with self.assertRaises(ValueError):
            evaluate_xgboost(frame, excluded_features={"label"})

    def test_train_test_schema_mismatch_is_rejected(self):
        import pandas as pd

        train = pd.DataFrame({"episode_id": ["e1"], "label": ["normal"], "action": ["LOGIN"]})
        test = pd.DataFrame({"episode_id": ["e2"], "label": ["normal"], "result": ["SUCCESS"]})
        with self.assertRaises(ValueError):
            validate_feature_schema(train, test)

    def test_xml_malformed_and_unsupported_structure_are_reported(self):
        engine = UniversalIngestionEngine()
        malformed = self._temp_file(".xml", "<logs><event>")
        report = engine.ingest_detailed(malformed, strict=False)
        self.assertEqual(report.valid_count, 0)
        self.assertTrue(any("invalid_xml" in error for error in report.errors))

        unsupported = self._temp_file(".xml", "<wrapper><item>value</item></wrapper>")
        report = engine.ingest_detailed(unsupported, strict=False)
        self.assertEqual(report.valid_count, 0)
        self.assertTrue(any("unsupported_xml_structure" in error for error in report.errors))

    def test_xml_missing_required_fields_are_visible(self):
        path = self._temp_file(".xml", "<logs><event><event_id>1</event_id></event></logs>")
        report = UniversalIngestionEngine().ingest_detailed(path, strict=False)
        self.assertEqual(report.valid_count, 1)
        self.assertIn("missing_required_field:timestamp", report.warnings)
        self.assertIn("missing_required_field:action", report.warnings)

    def test_rfc3164_year_policy_preserves_unresolved_time(self):
        line = '<34>Dec 31 23:59:59 server sshd[1]: Failed password for alice from 192.0.2.1 port 22'
        unresolved = SyslogAdapter.normalize_record(line)
        self.assertEqual(unresolved.timestamp, "UNKNOWN_TIMESTAMP")
        self.assertIn("missing_year_timestamp:reference_year_required", unresolved.quality_issues)
        self.assertEqual(unresolved.resource_details["original_timestamp"], "Dec 31 23:59:59")
        resolved = SyslogAdapter.normalize_record(line, reference_year=2026)
        self.assertTrue(resolved.timestamp.startswith("2026-12-31T23:59:59"))
        self.assertEqual(resolved.provenance["timestamp"], "syslog.timestamp")

    def test_ingestion_manifest_and_event_reference_are_verifiable(self):
        path = self._temp_file(".json", json.dumps({"event_id": "one", "action": "READ"}))
        report = UniversalIngestionEngine().ingest_detailed(path, strict=False)
        self.assertEqual(report.records[0].source_reference["source_record_index"], 1)
        verification = verify_source_manifest(report.evidence_manifest)
        self.assertTrue(verification["exists"])
        self.assertTrue(verification["unchanged"])
        Path(path).write_text('{"event_id":"one","action":"CHANGED"}', encoding="utf-8")
        self.assertFalse(verify_source_manifest(report.evidence_manifest)["unchanged"])

    def test_correlation_uses_observable_context_and_preserves_references(self):
        records = [
            {"timestamp": "2026-01-01T00:00:00Z", "actor": "alice", "source_ip": "192.0.2.1", "action": "LOGIN", "result": "FAILED", "label": "normal", "source_reference": {"source_record_index": 1}},
            {"timestamp": "2026-01-01T00:02:00Z", "actor": "alice", "source_ip": "192.0.2.1", "action": "LOGIN", "result": "FAILED", "label": "attack", "source_reference": {"source_record_index": 2}},
            {"timestamp": "2026-01-01T01:00:00Z", "actor": "bob", "source_ip": "192.0.2.2", "action": "READ", "result": "SUCCESS", "label": "attack", "source_reference": {"source_record_index": 3}},
        ]
        incidents = correlate_events(records, time_window_seconds=300)
        self.assertEqual([item["event_count"] for item in incidents], [2, 1])
        self.assertEqual(incidents[0]["events"][1]["source_reference"]["source_record_index"], 2)
        self.assertNotIn("label", json.dumps(incidents[0]))
        self.assertIn("shared_actor", incidents[0]["events"][1]["relationship_reasons"])

    def test_correlation_does_not_group_unknown_context(self):
        incidents = correlate_events([
            {"timestamp": "UNKNOWN_TIMESTAMP", "action": "READ"},
            {"timestamp": "UNKNOWN_TIMESTAMP", "action": "READ"},
        ])
        self.assertEqual(len(incidents), 2)

    def test_public_dataset_adapter_reports_pending_without_fabricating_results(self):
        report = inspect_dataset("data/does-not-exist/CICIDS2017.csv", "CICIDS2017")
        self.assertFalse(report["available"])
        self.assertEqual(report["evaluation_status"], "pending_dataset_not_available_locally")


if __name__ == "__main__":
    unittest.main()
