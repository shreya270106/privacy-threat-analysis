
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any

from universal_ingestion.schema import NormalizedLog
from universal_ingestion.adapters.json_adapter import JSONAdapter
from universal_ingestion.adapters.csv_adapter import CSVAdapter
from universal_ingestion.adapters.syslog_adapter import SyslogAdapter
from universal_ingestion.adapters.xml_adapter import XMLAdapter


class UniversalIngestionEngine:
    """
    Central engine that identifies log file formats,
    selects the appropriate adapter, and returns
    normalized log records.
    """

    ADAPTERS = {
        ".json": JSONAdapter,
        ".jsonl": JSONAdapter,
        ".csv": CSVAdapter,
        ".log": SyslogAdapter,
        ".syslog": SyslogAdapter,
        ".xml": XMLAdapter,
    }

    @dataclass
    class Report:
        records: list[NormalizedLog] = field(default_factory=list)
        source_format: str = "unknown"
        valid_count: int = 0
        invalid_count: int = 0
        warnings: list[str] = field(default_factory=list)
        errors: list[str] = field(default_factory=list)
        field_mapping: dict[str, str] = field(default_factory=dict)

    def ingest(
        self,
        file_path: str,
        file_format: str | None = None,
    ) -> list[NormalizedLog]:
        """
        Ingest a log file and return normalized records.

        Args:
            file_path: Path to the input log file.
            file_format: Optional format override
                         (json, csv, syslog, xml).

        Returns:
            List of NormalizedLog objects.
        """

        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                f"Input log file not found: {file_path}"
            )

        if not path.is_file():
            raise ValueError(
                f"Input path is not a file: {file_path}"
            )

        if file_format:
            extension = file_format.lower().strip()

            if not extension.startswith("."):
                extension = "." + extension
        else:
            extension = path.suffix.lower()

        adapter_class = self.ADAPTERS.get(extension)

        if adapter_class is None:
            supported = ", ".join(
                sorted(ext.lstrip(".") for ext in self.ADAPTERS)
            )

            raise ValueError(
                f"Unsupported log format: {extension}. "
                f"Supported formats: {supported}"
            )

        logs = adapter_class.read_file(str(path), strict=True)

        return logs

    def ingest_file(self, file_path: str, file_format: str | None = None, strict: bool = True):
        """Backward-compatible alias for :meth:`ingest`."""
        return self.ingest(file_path, file_format=file_format) if strict else self.ingest_detailed(file_path, file_format=file_format, strict=False).records

    def ingest_detailed(self, file_path: str, file_format: str | None = None, strict: bool = False) -> Report:
        """Ingest while returning quality metadata and optionally retaining valid rows."""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Input log file not found: {file_path}")
        extension = (file_format or path.suffix).lower().strip()
        if not extension.startswith("."):
            extension = "." + extension
        adapter_class = self.ADAPTERS.get(extension)
        if adapter_class is None:
            raise ValueError(f"Unsupported log format: {extension}")
        try:
            records = adapter_class.read_file(str(path), strict=strict)
            errors = list(getattr(adapter_class, "LAST_ERRORS", []))
        except ValueError as exc:
            if strict:
                raise
            records = []
            errors = [str(exc)]
        return self.Report(
            records=records,
            source_format=extension.lstrip("."),
            valid_count=len(records),
            invalid_count=len(errors),
            errors=errors,
            field_mapping={"event_id": "event_id/id", "actor": "actor/actor_id/username/user", "source_ip": "source_ip/src_ip/ip", "action": "action/event_type", "result": "result/outcome", "attack_type": "attack_type/attack_label/label"},
        )
