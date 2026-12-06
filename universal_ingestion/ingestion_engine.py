
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any

from universal_ingestion.schema import NormalizedLog
from universal_ingestion.adapters.json_adapter import JSONAdapter
from universal_ingestion.adapters.csv_adapter import CSVAdapter
from universal_ingestion.adapters.syslog_adapter import SyslogAdapter
from universal_ingestion.adapters.xml_adapter import XMLAdapter
from evidence_integrity import build_source_manifest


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
        mapping_ambiguities: list[str] = field(default_factory=list)
        missing_or_invalid_fields: list[str] = field(default_factory=list)
        unknown_fields: list[str] = field(default_factory=list)
        unknown_domain_count: int = 0
        evidence_manifest: dict[str, Any] = field(default_factory=dict)

    def ingest(
        self,
        file_path: str,
        file_format: str | None = None,
        field_mapping: dict[str, str] | None = None,
        reference_year: int | None = None,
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

        adapter_kwargs = {"strict": True, "field_mapping": field_mapping}
        if adapter_class is SyslogAdapter:
            adapter_kwargs["reference_year"] = reference_year
        logs = adapter_class.read_file(str(path), **adapter_kwargs)

        for index, record in enumerate(logs, start=1):
            record.source_reference = {
                "source_filename": path.name,
                "source_record_index": index,
                "source_format": extension.lstrip("."),
            }
        return logs

    def ingest_file(self, file_path: str, file_format: str | None = None, strict: bool = True, field_mapping: dict[str, str] | None = None, reference_year: int | None = None):
        """Backward-compatible alias for :meth:`ingest`."""
        return self.ingest(file_path, file_format=file_format, field_mapping=field_mapping, reference_year=reference_year) if strict else self.ingest_detailed(file_path, file_format=file_format, strict=False, field_mapping=field_mapping, reference_year=reference_year).records

    def ingest_detailed(self, file_path: str, file_format: str | None = None, strict: bool = False, field_mapping: dict[str, str] | None = None, reference_year: int | None = None) -> Report:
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
            adapter_kwargs = {"strict": strict, "field_mapping": field_mapping}
            if adapter_class is SyslogAdapter:
                adapter_kwargs["reference_year"] = reference_year
            records = adapter_class.read_file(str(path), **adapter_kwargs)
            errors = list(getattr(adapter_class, "LAST_ERRORS", []))
        except ValueError as exc:
            if strict:
                raise
            records = []
            errors = [str(exc)]
        mappings = {}
        ambiguities = set()
        quality_issues = set()
        unknown_fields = set()
        unknown_domains = 0
        for index, record in enumerate(records, start=1):
            record.source_reference = {
                "source_filename": path.name,
                "source_record_index": index,
                "source_format": extension.lstrip("."),
            }
            for canonical, source in record.provenance.items():
                mappings.setdefault(canonical, set()).add(source)
            for issue in record.quality_issues:
                if issue.startswith("ambiguous_mapping:"):
                    ambiguities.add(issue)
                else:
                    quality_issues.add(issue)
            unknown_fields.update(record.additional_attributes.keys())
            if record.source_domain in {"", "UNKNOWN"}:
                unknown_domains += 1
        mapping_output = {
            canonical: ", ".join(sorted(sources))
            for canonical, sources in mappings.items()
        }
        manifest = build_source_manifest(
            path,
            extension.lstrip("."),
            field_mapping=mapping_output,
            processing_config={
                "strict": strict,
                "reference_year": reference_year,
            },
        )
        return self.Report(
            records=records,
            source_format=extension.lstrip("."),
            valid_count=len(records),
            invalid_count=len(errors),
            errors=errors,
            warnings=sorted(quality_issues),
            field_mapping=mapping_output,
            mapping_ambiguities=sorted(ambiguities),
            missing_or_invalid_fields=sorted(quality_issues),
            unknown_fields=sorted(str(field) for field in unknown_fields if field is not None),
            unknown_domain_count=unknown_domains,
            evidence_manifest=manifest,
        )
