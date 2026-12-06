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
    def read_file(file_path: str, strict: bool = True, field_mapping: dict[str, str] | None = None) -> list[NormalizedLog]:
        CSVAdapter.LAST_ERRORS = []
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(f"CSV log file not found: {file_path}")

        logs = []

        with path.open("r", encoding="utf-8-sig", newline="") as file:
            sample = file.read(8192)
            file.seek(0)
            try:
                dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
            except csv.Error:
                dialect = csv.excel
            reader = csv.DictReader(file, dialect=dialect)

            if not reader.fieldnames:
                return []

            for row_number, row in enumerate(reader, start=2):
                try:
                    logs.append(CSVAdapter.normalize_record(row, field_mapping=field_mapping))
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    if not strict:
                        CSVAdapter.LAST_ERRORS.append(f"row {row_number}: {exc}")
                        continue
                    raise ValueError(
                        f"Invalid CSV record at row {row_number}: {exc}"
                    ) from exc

        return logs

    @staticmethod
    def normalize_record(record: dict[str, Any], field_mapping: dict[str, str] | None = None) -> NormalizedLog:
        def get_value(*names: str, default: str = "") -> str:
            for name in names:
                value = record.get(name)
                if value is not None and str(value).strip() != "":
                    return str(value).strip()
            return default

        # The canonical mapper handles both the original and handoff schemas.
        return NormalizedLog.from_mapping(record, source_format="csv", field_mapping=field_mapping)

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
