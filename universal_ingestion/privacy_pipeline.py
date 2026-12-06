from pathlib import Path

from universal_ingestion.ingestion_engine import (
    UniversalIngestionEngine
)

from privacy_engine.privacy_engine import PrivacyEngine


class IngestionPrivacyPipeline:
    """
    Connects Universal Ingestion Engine with Privacy Engine.

    Flow:
    Input File
        -> Universal Ingestion
        -> Normalized Records
        -> Remove raw_event
        -> Privacy Transformation
        -> L0, L1, L2, L3
    """

    def __init__(self):
        self.ingestion_engine = UniversalIngestionEngine()
        self.privacy_engine = PrivacyEngine()

    def process_file(self, file_path: str):
        """
        Ingest a file and generate all privacy levels.
        """

        normalized_logs = self.ingestion_engine.ingest(file_path)
        return self.process_normalized(normalized_logs)

    def process_normalized(self, normalized_logs):
        """Apply all privacy levels to already-ingested normalized records."""

        print(
            f"Successfully ingested {len(normalized_logs)} records."
        )

        # Step 2: Convert objects to dictionaries.
        # Exclude raw_event from privacy processing.
        safe_logs = [
            self.privacy_engine.sanitize_record(log.to_dict(include_raw=False))
            for log in normalized_logs
        ]

        # Step 3: Apply privacy levels
        l0 = self.privacy_engine.apply_l0(safe_logs)
        l1 = self.privacy_engine.apply_l1(safe_logs)
        l2 = self.privacy_engine.apply_l2(safe_logs)
        l3 = self.privacy_engine.apply_l3(safe_logs)

        return {
            "L0": l0,
            "L1": l1,
            "L2": l2,
            "L3": l3,
        }

    @staticmethod
    def save_outputs(results, output_dir="output/universal"):
        """
        Save privacy-level outputs as JSON files.
        """

        output_path = Path(output_dir)
        output_path.mkdir(
            parents=True,
            exist_ok=True
        )

        filenames = {
            "L0": "L0_raw.json",
            "L1": "L1_low.json",
            "L2": "L2_med.json",
            "L3": "L3_high.json",
        }

        for level, logs in results.items():

            filepath = output_path / filenames[level]

            PrivacyEngine.save_json(
                logs,
                str(filepath)
            )
