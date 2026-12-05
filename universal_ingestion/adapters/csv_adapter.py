import csv
import json
from pathlib import Path
from typing import Any

from universal_ingestion.schema import NormalizedLog


class CSVAdapter:
    """
    Reads CSV log files and converts rows into NormalizedLog objects.
    """

    @staticmethod
    def read_file(file_path: str, strict: bool = True) -> list[NormalizedLog]:
        CSVAdapter.LAST_ERRORS = []
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(f"CSV log file not found: {file_path}")

        logs = []

        with path.open("r", encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file)

            if not reader.fieldnames:
                return []

            for row_number, row in enumerate(reader, start=2):
                try:
                    logs.append(CSVAdapter.normalize_record(row))
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    if not strict:
                        CSVAdapter.LAST_ERRORS.append(f"row {row_number}: {exc}")
                        continue
                    raise ValueError(
                        f"Invalid CSV record at row {row_number}: {exc}"
                    ) from exc

        return logs

    @staticmethod
    def normalize_record(record: dict[str, Any]) -> NormalizedLog:
        def get_value(*names: str, default: str = "") -> str:
            for name in names:
                value = record.get(name)
                if value is not None and str(value).strip() != "":
                    return str(value).strip()
            return default

        # The canonical mapper handles both the original and handoff schemas.
        return NormalizedLog.from_mapping(record, source_format="csv")

        resource_details = record.get("resource_details", {})

        if isinstance(resource_details, str):
            resource_details = (
                json.loads(resource_details) if resource_details.strip() else {}
            )

        if not isinstance(resource_details, dict):
            resource_details = {"value": resource_details}

        is_attack_value = get_value("is_attack").lower()
        is_attack = is_attack_value in {"true", "1", "yes"}

        return NormalizedLog(
            event_id=get_value("event_id", "id"),
            source_type=get_value("source_type", default="UNKNOWN"),
            timestamp=get_value("timestamp"),
            actor=get_value("actor", "user", default="N/A"),
            source_ip=get_value("source_ip", "ip", default="N/A"),
            action=get_value("action", default="UNKNOWN"),
            resource_details=resource_details,
            result=get_value("result", default="UNKNOWN"),
            is_attack=is_attack,
            attack_type=get_value("attack_type", default="NONE"),
            raw_event=record,
        )
    LAST_ERRORS = []
