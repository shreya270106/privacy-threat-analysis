
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from universal_ingestion.schema import NormalizedLog


class XMLAdapter:
    """
    Reads XML log files and converts records into NormalizedLog objects.

    Supported structure:

    <logs>
        <log>
            <event_id>XML001</event_id>
            <actor>alice</actor>
            ...
        </log>
    </logs>
    """

    @staticmethod
    def read_file(file_path: str, strict: bool = True, field_mapping: dict[str, str] | None = None) -> list[NormalizedLog]:
        XMLAdapter.LAST_ERRORS = []
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                f"XML log file not found: {file_path}"
            )

        try:
            tree = ET.parse(path)
            root = tree.getroot()
        except ET.ParseError as exc:
            message = f"invalid_xml:{exc}"
            XMLAdapter.LAST_ERRORS.append(message)
            if strict:
                raise ValueError(f"Invalid XML file: {exc}") from exc
            return []

        logs = []

        # Support both <logs><log>...</log></logs>
        # and a single <log>...</log> root.
        root_name = root.tag.rsplit("}", 1)[-1]
        if root_name in {"log", "event"}:
            records = [root]
        else:
            records = [node for node in root.iter() if node.tag.rsplit("}", 1)[-1] in {"log", "event"}]

        if not records:
            message = "unsupported_xml_structure:no_log_or_event_elements"
            XMLAdapter.LAST_ERRORS.append(message)
            if strict:
                raise ValueError(message)
            return []

        for record_number, record in enumerate(records, start=1):
            try:
                normalized = XMLAdapter.normalize_record(record, field_mapping=field_mapping)
                logs.append(normalized)
            except (ValueError, TypeError) as exc:
                message = f"record {record_number}: {exc}"
                XMLAdapter.LAST_ERRORS.append(message)
                if strict:
                    raise ValueError(f"Invalid XML record at {record_number}: {exc}") from exc

        return logs

    @staticmethod
    def normalize_record(record: ET.Element, field_mapping: dict[str, str] | None = None) -> NormalizedLog:
        def local_name(tag: str) -> str:
            return tag.rsplit("}", 1)[-1].strip().lower()

        def get_value(name: str, default: str = "") -> str:
            wanted = name.lower()
            for element in record:
                if local_name(element.tag) == wanted and element.text is not None:
                    return element.text.strip()
            return default

        resource_details: dict[str, Any] = {}

        resource_element = next(
            (element for element in record if local_name(element.tag) == "resource_details"),
            None,
        )

        if resource_element is not None:
            for child in resource_element:
                resource_details[local_name(child.tag)] = child.text or ""

        is_attack_value = get_value("is_attack").lower()

        is_attack = is_attack_value in {
            "true",
            "1",
            "yes",
        }

        data = {local_name(child.tag): (child.text or "").strip() for child in record}
        if resource_details:
            data["resource_details"] = resource_details
        normalized = NormalizedLog.from_mapping(data, source_format="xml", field_mapping=field_mapping)
        for required in ("timestamp", "action"):
            if normalized.provenance.get(required) is None:
                normalized.quality_issues.append(f"missing_required_field:{required}")
        return normalized
    LAST_ERRORS = []
