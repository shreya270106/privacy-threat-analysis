import json
from pathlib import Path
from typing import Any

from universal_ingestion.schema import NormalizedLog


class JSONAdapter:
    """
    Reads JSON log files and converts records into NormalizedLog objects.
    Supports both JSON arrays and JSON Lines (one object per line).
    """

    @staticmethod
    def read_file(file_path: str, strict: bool = True) -> list[NormalizedLog]:
        JSONAdapter.LAST_ERRORS = []
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(f"JSON log file not found: {file_path}")

        with path.open("r", encoding="utf-8") as file:
            content = file.read().strip()

        if not content:
            return []

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Try JSON Lines format.
            data = []
            for line_number, line in enumerate(content.splitlines(), start=1):
                if not line.strip():
                    continue
                try:
                    data.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Invalid JSON on line {line_number}: {exc}"
                    ) from exc

        if isinstance(data, dict):
            # Support a wrapper such as {"logs": [...]}.
            if isinstance(data.get("logs"), list):
                data = data["logs"]
            else:
                data = [data]

        if not isinstance(data, list):
            raise ValueError("JSON input must contain an object or a list of objects.")

        logs = []
        errors = []
        for index, record in enumerate(data, start=1):
            try:
                logs.append(JSONAdapter.normalize_record(record))
            except (ValueError, TypeError) as exc:
                if strict:
                    raise ValueError(f"Invalid JSON record {index}: {exc}") from exc
                errors.append(f"record {index}: {exc}")
        JSONAdapter.LAST_ERRORS = errors
        return logs

    @staticmethod
    def normalize_record(record: dict[str, Any]) -> NormalizedLog:
        if not isinstance(record, dict):
            raise ValueError("Each JSON log record must be an object.")

        return NormalizedLog.from_mapping(record, source_format="json")
    LAST_ERRORS = []
