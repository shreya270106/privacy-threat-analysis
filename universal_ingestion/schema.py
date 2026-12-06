"""Canonical event schema and dataset-independent field mapping."""

from datetime import datetime, timezone
from ipaddress import ip_address
import re
from typing import Any

MISSING = "<MISSING>"
UNKNOWN_TIMESTAMP = "UNKNOWN_TIMESTAMP"


def normalize_field_name(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().lower()).strip("_")


FIELD_ALIASES = {
    "event_id": ("event_id", "eventid", "id", "record_id"),
    "timestamp": ("timestamp", "time", "event_time", "datetime", "date_time", "ts"),
    "actor": ("actor", "user", "username", "actor_id", "user_id"),
    "source_ip": ("source_ip", "src_ip", "client_ip", "remote_addr", "ip"),
    "destination_ip": ("destination_ip", "dst_ip", "target_ip", "dest_ip", "server_ip"),
    "source_domain": ("source_domain", "source_type", "source_category", "category"),
    "action": ("action", "event", "operation", "activity", "event_type"),
    "result": ("result", "outcome", "status", "decision"),
    "severity": ("severity", "priority", "risk_level"),
    "event_category": ("event_category", "event_class", "log_category"),
    "destination_port": ("destination_port", "dst_port", "target_port"),
    "bytes_out": ("bytes_out", "bytes_sent", "outbound_bytes"),
    "label": ("label", "ground_truth", "target", "malicious"),
    "is_attack": ("is_attack", "attack", "is_malicious"),
    "attack_type": ("attack_type", "attack_label", "threat_type"),
    "resource_details": ("resource_details", "details", "metadata"),
}

NORMAL_LABELS = {"NORMAL", "BENIGN", "CLEAN", "NONE", "FALSE", "0", "NO"}
GENERIC_ATTACK_LABELS = {"ATTACK", "MALICIOUS", "TRUE", "1", "YES"}
SPECIFIC_ATTACK_LABELS = {
    "BRUTE_FORCE": "BRUTE_FORCE",
    "RECONNAISSANCE": "WEB_RECON",
    "WEB_RECON": "WEB_RECON",
    "EXFILTRATION_SIMULATION": "DATA_EXFILTRATION",
    "DATA_EXFILTRATION": "DATA_EXFILTRATION",
}


def _text(value: Any, default: str = "") -> str:
    return default if value is None else str(value).strip()


def _bool_value(value: Any) -> tuple[bool | None, str | None]:
    if isinstance(value, bool):
        return value, None
    text = _text(value).upper()
    if text in {"1", "TRUE", "YES", "Y", "ATTACK", "DETECTED", "MALICIOUS"}:
        return True, None
    if text in {"0", "FALSE", "NO", "N", "NORMAL", "BENIGN", "NONE"}:
        return False, None
    if text == "":
        return None, "missing_boolean"
    return None, f"invalid_boolean:{text}"


def normalize_label(value: Any) -> tuple[str, str, bool | None, str | None]:
    if value is None or _text(value) == "":
        return "UNKNOWN_LABEL", "missing", None, "missing_label"
    text = _text(value).upper()
    if text in NORMAL_LABELS:
        return "NONE", "normal", False, None
    if text in GENERIC_ATTACK_LABELS:
        return "ATTACK", "generic_attack", True, None
    if text in SPECIFIC_ATTACK_LABELS:
        return SPECIFIC_ATTACK_LABELS[text], "specific_attack", True, None
    # An explicit non-normal label is not silently converted to benign. It is
    # conservatively counted as malicious for binary coverage while remaining
    # an unknown/unsupported category for multiclass evaluation.
    return text, "unknown", True, f"unknown_label:{text}"


def _normalize_timestamp(value: Any) -> tuple[str, str | None]:
    if value is None or _text(value) == "":
        return UNKNOWN_TIMESTAMP, "missing_timestamp"
    raw = _text(value)
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat(), None
    except (TypeError, ValueError):
        return raw, f"invalid_timestamp:{raw}"


def _validate_ip(value: Any, field: str) -> str | None:
    text = _text(value)
    if text in {"", "N/A", "UNKNOWN", "<MISSING>"}:
        return None
    try:
        ip_address(text)
    except ValueError:
        return f"invalid_{field}:{text}"
    return None


class NormalizedLog:
    """Canonical event with provenance and non-destructive extra attributes."""

    def __init__(
        self, event_id: str = "", source_type: str = "UNKNOWN",
        timestamp: str = UNKNOWN_TIMESTAMP, actor: str = "N/A",
        source_ip: str = "N/A", destination_ip: str = "N/A",
        action: str = "UNKNOWN", resource_details: dict[str, Any] | None = None,
        result: str = "UNKNOWN", severity: str = "UNKNOWN",
        event_category: str = "UNKNOWN", destination_port: int | str | None = None,
        bytes_out: int | float | str | None = None, is_attack: bool | None = None,
        attack_type: str = "UNKNOWN_LABEL", label_state: str = "missing",
        raw_event: Any = None, source_format: str = "unknown",
        provenance: dict[str, str] | None = None,
        quality_issues: list[str] | None = None,
        additional_attributes: dict[str, Any] | None = None,
        source_reference: dict[str, Any] | None = None,
    ):
        self.event_id = event_id
        self.source_type = source_type
        self.source_domain = source_type
        self.timestamp = timestamp
        self.actor = actor
        self.source_ip = source_ip
        self.destination_ip = destination_ip
        self.action = action
        self.resource_details = resource_details or {}
        self.result = result
        self.severity = severity
        self.event_category = event_category
        self.destination_port = destination_port
        self.bytes_out = bytes_out
        self.is_attack = is_attack
        self.attack_type = attack_type
        self.label_state = label_state
        self.raw_event = raw_event
        self.source_format = source_format
        self.provenance = provenance or {}
        self.quality_issues = quality_issues or []
        self.additional_attributes = additional_attributes or {}
        self.source_reference = source_reference or {}

    def to_dict(self, include_raw: bool = True) -> dict[str, Any]:
        record = {
            "event_id": self.event_id, "source_type": self.source_type,
            "source_domain": self.source_domain, "timestamp": self.timestamp,
            "actor": self.actor, "source_ip": self.source_ip,
            "destination_ip": self.destination_ip, "action": self.action,
            "resource_details": self.resource_details, "result": self.result,
            "severity": self.severity, "event_category": self.event_category,
            "destination_port": self.destination_port, "bytes_out": self.bytes_out,
            "is_attack": self.is_attack, "attack_type": self.attack_type,
            "label_state": self.label_state, "source_format": self.source_format,
            "provenance": self.provenance, "quality_issues": self.quality_issues,
            "additional_attributes": self.additional_attributes,
            "source_reference": self.source_reference,
        }
        if include_raw:
            record["raw_event"] = self.raw_event
        return record

    @classmethod
    def from_mapping(cls, record: dict[str, Any], source_format: str = "unknown", field_mapping: dict[str, str] | None = None):
        if not isinstance(record, dict):
            raise ValueError("A log record must be an object")
        normalized = {normalize_field_name(key): key for key in record}
        mapping: dict[str, str] = {}
        issues: list[str] = []

        def choose(canonical: str):
            configured = (field_mapping or {}).get(canonical)
            candidates = (configured,) if configured else FIELD_ALIASES.get(canonical, (canonical,))
            matches = [normalized[normalize_field_name(name)] for name in candidates if normalize_field_name(name) in normalized]
            if not configured and canonical == "result" and "status" in normalized:
                issues.append("ambiguous_mapping:result:status_requires_explicit_configuration")
                return None
            if len(matches) > 1:
                issues.append(f"ambiguous_mapping:{canonical}:{','.join(matches)}")
                return None
            if matches:
                mapping[canonical] = matches[0]
                return record[matches[0]]
            return None

        event_id = _text(choose("event_id"), "")
        timestamp, timestamp_issue = _normalize_timestamp(choose("timestamp"))
        if timestamp_issue:
            issues.append(timestamp_issue)
        actor = _text(choose("actor"), "N/A") or "N/A"
        source_ip = _text(choose("source_ip"), "N/A") or "N/A"
        destination_ip = _text(choose("destination_ip"), "N/A") or "N/A"
        for value, field in ((source_ip, "source_ip"), (destination_ip, "destination_ip")):
            issue = _validate_ip(value, field)
            if issue:
                issues.append(issue)
                raise ValueError(issue)

        source_value = _text(choose("source_domain"), "UNKNOWN").upper() or "UNKNOWN"
        source_type = {"AUTHENTICATION": "AUTH", "AUTH": "AUTH", "WEB": "WEB_ACCESS", "WEB_ACCESS": "WEB_ACCESS", "FILE_DOWNLOAD": "FILE_DOWNLOAD"}.get(source_value, source_value)
        action = _text(choose("action"), "UNKNOWN") or "UNKNOWN"
        result = _text(choose("result"), "UNKNOWN").upper() or "UNKNOWN"
        result = {"FAILURE": "FAILED", "ALLOW": "ALLOW", "SUCCESS": "SUCCESS", "DETECTED": "DETECTED"}.get(result, result)
        severity = _text(choose("severity"), "UNKNOWN") or "UNKNOWN"
        event_category = _text(choose("event_category"), "UNKNOWN") or "UNKNOWN"
        resource = choose("resource_details")
        if resource is None:
            resource = {}
        if not isinstance(resource, dict):
            resource = {"value": resource}

        label_value = choose("attack_type")
        if label_value is None:
            label_value = choose("label")
        attack_type, label_state, label_flag, label_issue = normalize_label(label_value)
        if label_issue:
            issues.append(label_issue)
        bool_raw = choose("is_attack")
        bool_flag, bool_issue = _bool_value(bool_raw) if bool_raw is not None else (None, None)
        if bool_issue:
            issues.append(bool_issue)
        if bool_flag is not None and label_flag is not None and bool_flag != label_flag:
            issues.append("ambiguous_attack_truth:is_attack_conflicts_with_label")
            label_state = "ambiguous"
        is_attack = bool_flag if bool_flag is not None else label_flag

        port = choose("destination_port")
        if port not in (None, ""):
            try:
                port = int(port)
            except (TypeError, ValueError):
                issues.append(f"invalid_destination_port:{port}")
        bytes_out = choose("bytes_out")
        if bytes_out not in (None, ""):
            try:
                bytes_out = float(bytes_out) if "." in str(bytes_out) else int(bytes_out)
            except (TypeError, ValueError):
                issues.append(f"invalid_bytes_out:{bytes_out}")

        reserved = set(mapping.values())
        additional = {key: value for key, value in record.items() if key not in reserved}
        for key in ("episode_id", "scenario", "message", "protocol"):
            if key in record and key not in resource:
                resource[key] = record[key]
        if "event_type" in record and "event_type" not in resource:
            resource["event_type"] = record["event_type"]

        return cls(
            event_id=event_id, source_type=source_type, timestamp=timestamp,
            actor=actor, source_ip=source_ip, destination_ip=destination_ip,
            action=action, resource_details=resource, result=result,
            severity=severity, event_category=event_category,
            destination_port=port, bytes_out=bytes_out, is_attack=is_attack,
            attack_type=attack_type, label_state=label_state, raw_event=record,
            source_format=source_format, provenance=mapping,
            quality_issues=issues, additional_attributes=additional,
        )
