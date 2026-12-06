import unittest
from collections import Counter

from privacy_engine.privacy_engine import PrivacyEngine
from threat_engine.detector import detect_attack
from threat_engine.metrics import evaluate_binary_predictions, evaluate_predictions
from universal_ingestion.adapters.csv_adapter import CSVAdapter
from universal_ingestion.adapters.json_adapter import JSONAdapter
from universal_ingestion.privacy_pipeline import IngestionPrivacyPipeline
from universal_ingestion.schema import NormalizedLog


class DashboardThreatDetectionRegressionTests(unittest.TestCase):
    def test_security_events_metrics_across_all_privacy_levels(self):
        levels = IngestionPrivacyPipeline().process_file("data/security_events.csv")
        for level, records in levels.items():
            metrics = evaluate_predictions(records, [detect_attack(record) for record in records])
            self.assertEqual(metrics["total_records"], 3000, level)
            self.assertEqual(metrics["attack_records"], 1825, level)
            self.assertEqual(metrics["detected_attacks"], 747, level)
            self.assertAlmostEqual(metrics["accuracy"], 1922 / 3000, places=12)
            self.assertAlmostEqual(metrics["attack_detection_rate"], 747 / 1825, places=12)
            self.assertEqual(metrics["per_class"]["BRUTE_FORCE"]["true_positive"], 248)
            self.assertEqual(metrics["per_class"]["WEB_RECON"]["true_positive"], 371)
            self.assertEqual(metrics["per_class"]["DATA_EXFILTRATION"]["true_positive"], 128)

    def test_mixed_benign_and_attack_records_use_is_attack(self):
        logs = [
            NormalizedLog.from_mapping({"category": "authentication", "event_type": "failed_login", "outcome": "failure", "attack_label": "benign"}).to_dict(False),
            NormalizedLog.from_mapping({"category": "authentication", "event_type": "repeated_login_failures", "outcome": "detected", "attack_label": "brute_force"}).to_dict(False),
        ]
        metrics = evaluate_predictions(logs, ["NONE", "BRUTE_FORCE"])
        self.assertEqual(metrics["attack_records"], 1)
        self.assertEqual(metrics["correct_predictions"], 2)
        self.assertEqual(metrics["accuracy"], 1.0)
        self.assertEqual(metrics["detected_attacks"], 1)

    def test_unknown_attack_label_remains_attack_but_not_supported_class(self):
        log = NormalizedLog.from_mapping({"attack_label": "novel_attack", "is_attack": "true"}).to_dict(False)
        metrics = evaluate_predictions([log], ["NONE"])
        self.assertEqual(log["attack_type"], "NOVEL_ATTACK")
        self.assertEqual(metrics["attack_records"], 1)
        self.assertEqual(metrics["detected_attacks"], 0)
        self.assertEqual(metrics["per_class"]["BRUTE_FORCE"]["true_positive"], 0)

    def test_complete_confusion_matrix_includes_unsupported_categories(self):
        levels = IngestionPrivacyPipeline().process_file("data/security_events.csv")
        records = levels["L0"]
        metrics = evaluate_predictions(records, [detect_attack(record) for record in records])
        labels = metrics["confusion_matrix"]["labels"]
        rows = metrics["confusion_matrix"]["rows"]
        self.assertEqual(labels, [
            "NONE", "BRUTE_FORCE", "WEB_RECON", "DATA_EXFILTRATION",
            "INTRUSION_SIMULATION", "MALWARE_SIMULATION", "PORT_SCAN", "SUSPICIOUS",
        ])
        self.assertEqual(rows, [
            [1175, 0, 0, 0, 0, 0, 0, 0],
            [0, 248, 0, 0, 0, 0, 0, 0],
            [0, 0, 371, 0, 0, 0, 0, 0],
            [0, 0, 0, 128, 0, 0, 0, 0],
            [142, 0, 0, 0, 0, 0, 0, 0],
            [106, 0, 0, 0, 0, 0, 0, 0],
            [114, 0, 0, 0, 0, 0, 0, 0],
            [716, 0, 0, 0, 0, 0, 0, 0],
        ])
        self.assertEqual(sum(sum(row) for row in rows), 3000)
        self.assertEqual(metrics["correct_predictions"], 1922)
        self.assertAlmostEqual(metrics["accuracy"], 1922 / 3000)
        self.assertEqual(metrics["unsupported_ground_truth"], {
            "INTRUSION_SIMULATION": 142,
            "MALWARE_SIMULATION": 106,
            "PORT_SCAN": 114,
            "SUSPICIOUS": 716,
        })

    def test_supported_detector_categories_are_preserved_by_privacy_engine(self):
        source = [{
            "actor": "alice", "source_ip": "192.0.2.10", "timestamp": "2026-01-01T00:00:00Z",
            "source_type": "AUTH", "action": "REPEATED_LOGIN_FAILURES", "result": "DETECTED",
            "attack_type": "BRUTE_FORCE", "is_attack": True, "resource_details": {"event_type": "REPEATED_LOGIN_FAILURES"},
        }, {
            "actor": "bob", "source_ip": "192.0.2.11", "timestamp": "2026-01-01T00:00:00Z",
            "source_type": "WEB_ACCESS", "action": "SENSITIVE_PATH_PROBE", "result": "DENIED",
            "attack_type": "WEB_RECON", "is_attack": True, "resource_details": {},
        }, {
            "actor": "carol", "source_ip": "192.0.2.12", "timestamp": "2026-01-01T00:00:00Z",
            "source_type": "THREAT", "action": "DATA_EXFILTRATION_ALERT", "result": "DETECTED",
            "attack_type": "DATA_EXFILTRATION", "is_attack": True, "resource_details": {},
        }]
        engine = PrivacyEngine("regression-key")
        levels = {"L0": engine.apply_l0(source), "L1": engine.apply_l1(source), "L2": engine.apply_l2(source), "L3": engine.apply_l3(source)}
        for level, records in levels.items():
            predictions = [detect_attack(record) for record in records]
            self.assertEqual(predictions, ["BRUTE_FORCE", "WEB_RECON", "DATA_EXFILTRATION"], level)

    def test_100k_schema_is_supported_without_using_generic_labels(self):
        for path, adapter in [
            ("data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.csv", CSVAdapter),
            ("data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl", JSONAdapter),
        ]:
            normalized = adapter.read_file(path, strict=True)
            self.assertEqual(len(normalized), 100000, path)
            records = [record.to_dict(include_raw=False) for record in normalized]
            self.assertEqual(Counter(record["attack_type"] for record in records), {
                "NONE": 90909,
                "ATTACK": 9091,
            })
            self.assertEqual(set(record["source_type"] for record in records), {"UNKNOWN"})

            predictions = [detect_attack(record) for record in records]
            metrics = evaluate_predictions(records, predictions)
            self.assertEqual(metrics["attack_records"], 9091)
            self.assertEqual(metrics["false_positive_records"], 0)
            self.assertEqual(metrics["unsupported_attack_records"], 9091)
            self.assertEqual(metrics["unsupported_attack_predictions"], {
                "ATTACK->BRUTE_FORCE": 608,
                "ATTACK->DATA_EXFILTRATION": 338,
                "ATTACK->WEB_RECON": 301,
            })
            self.assertEqual(metrics["supported_detections"], 1247)
            self.assertEqual(metrics["detected_attacks"], 1247)
            self.assertEqual(metrics["false_negative_records"], 7844)
            self.assertEqual(metrics["attack_category_errors"], 9091)
            self.assertEqual(metrics["correct_predictions"], 90909)
            self.assertAlmostEqual(metrics["accuracy"], 0.90909)
            self.assertAlmostEqual(metrics["attack_detection_rate"], 1247 / 9091)

    def test_detector_uses_observable_fields_not_ground_truth_or_ids(self):
        base = {
            "source_type": "UNKNOWN",
            "action": "LOGIN",
            "result": "FAILED",
            "is_attack": True,
            "attack_type": "ATTACK",
            "label": "attack",
            "scenario": "brute_force",
            "event_id": "EV-1",
            "episode_id": "EXP_BRUTE_FORCE_1",
            "resource_details": {},
        }
        expected = detect_attack(base)
        self.assertEqual(expected, "BRUTE_FORCE")
        for field in ("is_attack", "attack_type", "label", "scenario", "event_id", "episode_id"):
            changed = dict(base)
            changed[field] = "completely-different"
            self.assertEqual(detect_attack(changed), expected, field)
            removed = dict(base)
            removed.pop(field)
            self.assertEqual(detect_attack(removed), expected, field)

    def test_generic_events_are_not_automatically_malicious(self):
        self.assertEqual(detect_attack({"action": "LOGIN", "result": "SUCCESS"}), "NONE")
        self.assertEqual(detect_attack({"action": "WEB_REQUEST", "result": "SUCCESS"}), "NONE")
        self.assertEqual(detect_attack({"action": "FILE_TRANSFER", "result": "SUCCESS"}), "NONE")
        self.assertEqual(detect_attack({"action": "OUTBOUND_TRANSFER", "result": "SUCCESS"}), "NONE")

    def test_complete_metrics_separate_binary_errors_from_category_errors(self):
        logs = [
            {"is_attack": False, "attack_type": "NONE"},
            {"is_attack": True, "attack_type": "ATTACK"},
            {"is_attack": True, "attack_type": "ATTACK"},
        ]
        metrics = evaluate_predictions(logs, ["NONE", "BRUTE_FORCE", "NONE"])
        self.assertEqual(metrics["false_positive_records"], 0)
        self.assertEqual(metrics["false_negative_records"], 1)
        self.assertEqual(metrics["attack_category_errors"], 2)
        self.assertEqual(metrics["unsupported_attack_predictions"], {"ATTACK->BRUTE_FORCE": 1})
        self.assertEqual(metrics["confusion_matrix"]["rows"], [
            [1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0],
            [1, 1, 0, 0, 0],
        ])

    def test_binary_conversion_treats_any_non_none_as_attack(self):
        metrics = evaluate_binary_predictions(
            ["normal", "attack", "attack", "normal"],
            ["NONE", "BRUTE_FORCE", "WEB_RECON", "DATA_EXFILTRATION"],
        )
        self.assertEqual(metrics["true_positive"], 2)
        self.assertEqual(metrics["true_negative"], 1)
        self.assertEqual(metrics["false_positive"], 1)
        self.assertEqual(metrics["false_negative"], 0)
        self.assertEqual(metrics["confusion_matrix"]["rows"], [[1, 1], [0, 2]])

    def test_binary_metrics_accept_canonical_records_without_category_credit(self):
        logs = [
            {"label": "normal", "attack_type": "NONE"},
            {"label": "attack", "attack_type": "ATTACK"},
            {"label": "attack", "attack_type": "ATTACK"},
        ]
        binary = evaluate_binary_predictions(logs, ["NONE", "BRUTE_FORCE", "NONE"])
        multiclass = evaluate_predictions(logs, ["NONE", "BRUTE_FORCE", "NONE"])
        self.assertEqual(binary["true_positive"], 1)
        self.assertEqual(binary["false_negative"], 1)
        self.assertEqual(binary["false_positive"], 0)
        self.assertEqual(binary["accuracy"], 2 / 3)
        self.assertEqual(multiclass["correct_predictions"], 1)
        self.assertEqual(multiclass["accuracy"], 1 / 3)


if __name__ == "__main__":
    unittest.main()
