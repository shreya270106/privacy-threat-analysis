import json
import tempfile
import unittest

from universal_ingestion.ingestion_engine import UniversalIngestionEngine
from universal_ingestion.schema import NormalizedLog
from privacy_engine.privacy_engine import PrivacyEngine
from privacy_engine.transformations import PrivacyTransformer


class RegressionTests(unittest.TestCase):
    def test_ingest_file_alias_and_jsonl(self):
        engine = UniversalIngestionEngine()
        self.assertEqual(len(engine.ingest_file("data/raw_logs.json")), 1100)
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False, encoding="utf-8") as handle:
            json.dump({"event_id": "1", "is_attack": "false", "source_ip": "192.0.2.1"}, handle)
            handle.write("\n")
            path = handle.name
        self.assertFalse(engine.ingest(path)[0].is_attack)

    def test_hmac_is_deterministic_and_key_isolated(self):
        a = PrivacyTransformer("key-a"); b = PrivacyTransformer("key-a"); c = PrivacyTransformer("key-b")
        self.assertEqual(a.pseudonymize_actor("alice"), b.pseudonymize_actor("alice"))
        self.assertNotEqual(a.pseudonymize_actor("alice"), c.pseudonymize_actor("alice"))

    def test_nested_sensitive_fields_are_redacted(self):
        clean = PrivacyEngine.sanitize_record({"actor": "alice", "resource_details": {"token": "secret", "safe": 1}})
        self.assertNotIn("token", str(clean).lower())
        self.assertEqual(clean["resource_details"]["safe"], 1)

    def test_invalid_ip_is_rejected(self):
        with self.assertRaises(ValueError):
            NormalizedLog.from_mapping({"source_ip": "not-an-ip"})

    def test_real_datasets_are_supported(self):
        engine = UniversalIngestionEngine()
        for path in ["data/security_events.csv", "data/security_events.jsonl", "data/security_events.log", "data/security_events.xml", "data/DEVELOPER_HANDOFF/privacy_tradeoff_100000.jsonl"]:
            self.assertGreater(len(engine.ingest(path)), 0, path)


if __name__ == "__main__":
    unittest.main()
