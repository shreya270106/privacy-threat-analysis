import unittest
import json
from pathlib import Path

from universal_ingestion.privacy_pipeline import (
    IngestionPrivacyPipeline
)


class TestIngestionPrivacyPipeline(unittest.TestCase):

    def setUp(self):
        self.pipeline = IngestionPrivacyPipeline()

    def test_json_privacy_pipeline(self):

        results = self.pipeline.process_file(
            "data/raw_logs.json"
        )

        # Verify all privacy levels are generated
        self.assertEqual(
            set(results.keys()),
            {"L0", "L1", "L2", "L3"}
        )

        # Verify record counts
        for level in results:
            self.assertEqual(
                len(results[level]),
                1100
            )

        # Verify raw_event is not leaked
        for level in ["L1", "L2", "L3"]:
            for record in results[level]:
                self.assertNotIn(
                    "raw_event",
                    record
                )

    def test_all_formats(self):

        files = [
            "data/raw_logs.json",
            "data/sample_logs.csv",
            "data/sample_syslog.log",
            "data/sample_logs.xml",
        ]

        for file_path in files:

            with self.subTest(file=file_path):

                results = self.pipeline.process_file(
                    file_path
                )

                for level in ["L0", "L1", "L2", "L3"]:
                    self.assertGreater(
                        len(results[level]),
                        0
                    )

                    for record in results[level]:
                        self.assertNotIn(
                            "raw_event",
                            record
                        )


if __name__ == "__main__":
    unittest.main()