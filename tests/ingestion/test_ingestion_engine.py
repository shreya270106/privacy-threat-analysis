import unittest

from universal_ingestion.ingestion_engine import UniversalIngestionEngine


class TestUniversalIngestionEngine(unittest.TestCase):

    def setUp(self):
        self.engine = UniversalIngestionEngine()

    def test_json_ingestion(self):
        logs = self.engine.ingest("data/raw_logs.json")

        self.assertEqual(len(logs), 1100)
        self.assertEqual(logs[0].source_type, "AUTH")
        self.assertIsNotNone(logs[0].timestamp)

    def test_csv_ingestion(self):
        logs = self.engine.ingest("data/sample_logs.csv")

        self.assertEqual(len(logs), 2)
        self.assertEqual(logs[0].source_type, "AUTH")
        self.assertIsNotNone(logs[0].timestamp)

    def test_syslog_ingestion(self):
        logs = self.engine.ingest("data/sample_syslog.log")

        self.assertEqual(len(logs), 2)
        self.assertEqual(logs[0].source_type, "SYSLOG")
        self.assertIsNotNone(logs[0].timestamp)

    def test_xml_ingestion(self):
        logs = self.engine.ingest("data/sample_logs.xml")

        self.assertEqual(len(logs), 2)
        self.assertEqual(logs[0].source_type, "AUTH")
        self.assertIsNotNone(logs[0].timestamp)

    def test_unsupported_format(self):
        with self.assertRaises(ValueError):
            self.engine.ingest("data/example.txt")

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            self.engine.ingest("data/nonexistent.json")


if __name__ == "__main__":
    unittest.main()