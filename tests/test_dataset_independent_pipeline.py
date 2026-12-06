import csv
import json
import tempfile
import unittest
from pathlib import Path

from threat_engine.detector import detect_attack, detect_event
from threat_engine.metrics import evaluate_binary_predictions
from universal_ingestion.ingestion_engine import UniversalIngestionEngine
from universal_ingestion.schema import NormalizedLog


class DatasetIndependentPipelineTests(unittest.TestCase):
    def setUp(self):
        self.engine = UniversalIngestionEngine()

    def _write(self, suffix, content):
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False, encoding="utf-8", newline="")
        handle.write(content)
        handle.close()
        self.addCleanup(lambda: Path(handle.name).unlink(missing_ok=True))
        return handle.name

    def test_alias_mapping_and_provenance(self):
        path = self._write(
            ".json",
            json.dumps({
                "Time": "2026-01-01T00:00:00Z",
                "User": "alice",
                "Client IP": "192.0.2.1",
                "Target IP": "198.51.100.1",
                "Operation": "LOGIN",
                "Outcome": "FAILED",
                "Priority": "HIGH",
                "custom_field": "retained",
                "label": "attack",
            }),
        )
        record = self.engine.ingest(path)[0]
        self.assertEqual(record.actor, "alice")
        self.assertEqual(record.source_ip, "192.0.2.1")
        self.assertEqual(record.destination_ip, "198.51.100.1")
        self.assertEqual(record.action, "LOGIN")
        self.assertEqual(record.result, "FAILED")
        self.assertEqual(record.attack_type, "ATTACK")
        self.assertEqual(record.provenance["source_ip"], "Client IP")
        self.assertEqual(record.additional_attributes["custom_field"], "retained")

    def test_status_requires_explicit_mapping(self):
        record = NormalizedLog.from_mapping({"action": "READ", "status": "FAILED"})
        self.assertEqual(record.result, "UNKNOWN")
        self.assertTrue(any("status_requires_explicit_configuration" in issue for issue in record.quality_issues))
        configured = NormalizedLog.from_mapping({"action": "READ", "status": "FAILED"}, field_mapping={"result": "status"})
        self.assertEqual(configured.result, "FAILED")

    def test_semicolon_csv_and_column_order(self):
        path = self._write(
            ".csv",
            "result;action;source_ip;timestamp;actor\nSUCCESS;LOGIN;192.0.2.1;2026-01-01T00:00:00Z;alice\n",
        )
        record = self.engine.ingest(path)[0]
        self.assertEqual(record.action, "LOGIN")
        self.assertEqual(record.result, "SUCCESS")

    def test_namespaced_xml(self):
        path = self._write(
            ".xml",
            '<ns:logs xmlns:ns="urn:test"><ns:event><ns:timestamp>2026-01-01T00:00:00Z</ns:timestamp><ns:source_type>AUTH</ns:source_type><ns:action>LOGIN</ns:action><ns:result>FAILED</ns:result></ns:event></ns:logs>',
        )
        record = self.engine.ingest(path)[0]
        self.assertEqual(record.source_type, "AUTH")
        self.assertEqual(record.action, "LOGIN")

    def test_jsonl_permissive_mode_retains_malformed_diagnostic(self):
        path = self._write(
            ".jsonl",
            '{"action":"LOGIN"}\nnot-json\n{"action":"READ"}\n',
        )
        report = self.engine.ingest_detailed(path, strict=False)
        self.assertEqual(report.valid_count, 2)
        self.assertEqual(report.invalid_count, 1)
        self.assertTrue(any("invalid_json" in error for error in report.errors))

    def test_missing_timestamp_is_deterministic_and_reported(self):
        first = NormalizedLog.from_mapping({"action": "READ"})
        second = NormalizedLog.from_mapping({"action": "READ"})
        self.assertEqual(first.timestamp, "UNKNOWN_TIMESTAMP")
        self.assertEqual(first.timestamp, second.timestamp)
        self.assertIn("missing_timestamp", first.quality_issues)

    def test_detector_invariance_to_ground_truth_and_identifiers(self):
        base = {
            "source_type": "AUTH", "action": "LOGIN", "result": "FAILED",
            "label": "normal", "is_attack": False, "attack_type": "NONE",
            "scenario": "normal", "episode_id": "episode-1", "event_id": "event-1",
        }
        expected = detect_attack(base)
        for field in ("label", "is_attack", "attack_type", "scenario", "episode_id", "event_id"):
            changed = dict(base)
            changed[field] = "attack" if field != "is_attack" else True
            self.assertEqual(detect_attack(changed), expected, field)
            removed = dict(base)
            removed.pop(field)
            self.assertEqual(detect_attack(removed), expected, field)

    def test_detector_reports_insufficient_evidence_without_calling_it_benign(self):
        result = detect_event({})
        self.assertEqual(result["prediction"], "NONE")
        self.assertEqual(result["status"], "insufficient_evidence")

    def test_binary_metric_consistency(self):
        metrics = evaluate_binary_predictions(
            ["normal", "normal", "attack", "attack"],
            ["NONE", "WEB_RECON", "BRUTE_FORCE", "NONE"],
        )
        self.assertEqual((metrics["true_positive"], metrics["true_negative"], metrics["false_positive"], metrics["false_negative"]), (1, 1, 1, 1))
        self.assertAlmostEqual(metrics["accuracy"], 0.5)
        self.assertAlmostEqual(metrics["specificity"], 0.5)
        self.assertAlmostEqual(metrics["balanced_accuracy"], 0.5)


if __name__ == "__main__":
    unittest.main()
