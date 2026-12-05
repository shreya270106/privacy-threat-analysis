from datetime import datetime, timezone
from ipaddress import ip_address
import re
from typing import Any


class NormalizedLog:
    """
    Common structure used to represent logs from different sources.
    """

    def __init__(
        self,
        event_id: str = "",
        source_type: str = "UNKNOWN",
        timestamp: str = "",
        actor: str = "N/A",
        source_ip: str = "N/A",
        action: str = "UNKNOWN",
        resource_details: dict[str, Any] | None = None,
        result: str = "UNKNOWN",
        is_attack: bool = False,
        attack_type: str = "NONE",
        raw_event: Any = None,
        source_format: str = "unknown",
    ):
        self.event_id = event_id
        self.source_type = source_type
        self.timestamp = self._normalize_timestamp(timestamp)
        self.actor = actor
        self.source_ip = source_ip
        self.action = action
        self.resource_details = resource_details or {}
        self.result = result
        self.is_attack = is_attack
        self.attack_type = attack_type
        self.raw_event = raw_event
        self.source_format = source_format

    @staticmethod
    def _normalize_timestamp(value: str) -> str:
        """
        Convert timestamps into ISO 8601 UTC format.
        Missing timestamps receive the current UTC time.
        """

        if not value:
            return datetime.now(timezone.utc).isoformat()

        try:
            parsed = datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            )

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed.astimezone(timezone.utc).isoformat()

        except ValueError:
            return str(value)

    def to_dict(self, include_raw: bool = True) -> dict[str, Any]:
        """
        Convert the normalized log into a dictionary.

        include_raw=True:
            Includes the original source event.

        include_raw=False:
            Excludes the original source event.
        """

        record = {
            "event_id": self.event_id,
            "source_type": self.source_type,
            "timestamp": self.timestamp,
            "actor": self.actor,
            "source_ip": self.source_ip,
            "action": self.action,
            "resource_details": self.resource_details,
            "result": self.result,
            "is_attack": self.is_attack,
            "attack_type": self.attack_type,
            "source_format": self.source_format,
        }

        if include_raw:
            record["raw_event"] = self.raw_event

        return record

    @classmethod
    def from_mapping(cls, record: dict[str, Any], source_format: str = "unknown"):
        """Create a canonical record from project and developer-handoff schemas."""
        if not isinstance(record, dict):
            raise ValueError("A log record must be an object")

        def first(*names, default=None):
            for name in names:
                if name in record and record[name] is not None and str(record[name]).strip() != "":
                    return record[name]
            return default

        def bool_value(value):
            if isinstance(value, bool):
                return value
            if value is None:
                return False
            return str(value).strip().lower() in {"1", "true", "yes", "y", "attack", "detected"}

        source_ip = first("source_ip", "src_ip", "ip", default="N/A")
        source_ip = str(source_ip)
        if source_ip not in {"", "N/A", "unknown", "UNKNOWN", "None"}:
            try:
                ip_address(source_ip)
            except ValueError as exc:
                raise ValueError(f"Invalid source_ip: {source_ip}") from exc

        category = str(first("category", "source_type", "source_format", default="UNKNOWN")).upper()
        event_type = str(first("event_type", "action", "message", default="UNKNOWN"))
        outcome = str(first("outcome", "result", default="UNKNOWN")).upper()
        attack_label = str(first("attack_type", "attack_label", "label", default="NONE")).upper()
        is_attack = bool_value(first("is_attack", default=False)) or attack_label not in {"NONE", "BENIGN", "NORMAL", ""}
        resource = first("resource_details", default={})
        if resource is None:
            resource = {}
        if not isinstance(resource, dict):
            resource = {"value": resource}
        # Retain useful handoff fields as analytical metadata without losing them.
        for key in ("severity", "destination_ip", "destination_port", "protocol", "scenario_id", "episode_id", "message"):
            if key in record and key not in resource:
                resource[key] = record[key]
        return cls(
            event_id=str(first("event_id", "id", default="")),
            source_type=category,
            timestamp=str(first("timestamp", default="")),
            actor=str(first("actor", "actor_id", "username", "user", default="N/A")),
            source_ip=source_ip,
            action=event_type,
            resource_details=resource,
            result=outcome,
            is_attack=is_attack,
            attack_type=attack_label,
            raw_event=record,
            source_format=source_format,
        )
