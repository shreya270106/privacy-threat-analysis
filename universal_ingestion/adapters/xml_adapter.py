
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
    def read_file(file_path: str, strict: bool = True) -> list[NormalizedLog]:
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
            raise ValueError(
                f"Invalid XML file: {exc}"
            ) from exc

        logs = []

        # Support both <logs><log>...</log></logs>
        # and a single <log>...</log> root.
        root_name = root.tag.rsplit("}", 1)[-1]
        if root_name in {"log", "event"}:
            records = [root]
        else:
            records = [node for node in root.iter() if node.tag.rsplit("}", 1)[-1] in {"log", "event"}]

        for record in records:
            logs.append(XMLAdapter.normalize_record(record))

        return logs

    @staticmethod
    def normalize_record(record: ET.Element) -> NormalizedLog:
        def get_value(name: str, default: str = "") -> str:
            element = record.find(name)

            if element is not None and element.text is not None:
                return element.text.strip()

            return default

        resource_details: dict[str, Any] = {}

        resource_element = record.find("resource_details")

        if resource_element is not None:
            for child in resource_element:
                resource_details[child.tag] = child.text or ""

        is_attack_value = get_value("is_attack").lower()

        is_attack = is_attack_value in {
            "true",
            "1",
            "yes",
        }

        data = {child.tag.rsplit("}", 1)[-1]: (child.text or "").strip() for child in record}
        if resource_details:
            data["resource_details"] = resource_details
        return NormalizedLog.from_mapping(data, source_format="xml")
    LAST_ERRORS = []
