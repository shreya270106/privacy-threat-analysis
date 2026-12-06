"""Conservative observable-event correlation for investigation timelines."""

from __future__ import annotations

from datetime import datetime, timezone
from collections import defaultdict
from typing import Any


GROUND_TRUTH_FIELDS = {
    "label", "is_attack", "attack_type", "attack_label", "scenario",
    "episode_id", "event_id", "ground_truth", "target", "malicious",
}
MISSING_VALUES = {"", "N/A", "UNKNOWN", "UNKNOWN_TIMESTAMP", "<MISSING>", "NONE"}


def _record_dict(record: Any) -> dict[str, Any]:
    if hasattr(record, "to_dict"):
        return record.to_dict(include_raw=False)
    return dict(record)


def _observable(record: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in record.items()
        if key not in GROUND_TRUTH_FIELDS and key != "raw_event"
    }


def _usable(value: Any) -> bool:
    return str(value).strip().upper() not in MISSING_VALUES


def _timestamp(value: Any) -> datetime | None:
    if not _usable(value):
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _context(record: dict[str, Any]) -> dict[str, str]:
    context = {}
    for field in ("actor", "source_ip", "destination_ip", "source_domain", "source_type"):
        value = record.get(field)
        if _usable(value):
            context[field] = str(value)
    return context


def correlate_events(records, time_window_seconds: int = 300) -> list[dict[str, Any]]:
    """Group events using observable context and a configurable time window.

    Correlation is an inferred relationship, not confirmation of an attack.
    Events with no usable timestamp are only related when they share an exact
    observable context value; unknown context is never used to group events.
    """
    if time_window_seconds < 0:
        raise ValueError("time_window_seconds must be non-negative")
    normalized = [_record_dict(record) for record in records]
    incidents: list[dict[str, Any]] = []
    context_index = defaultdict(set)
    for index, record in enumerate(normalized, start=1):
        observable = _observable(record)
        context = _context(observable)
        current_time = _timestamp(observable.get("timestamp"))
        best = None
        best_score = 0
        best_reasons: list[str] = []
        candidate_ids = set()
        for field, value in context.items():
            candidate_ids.update(context_index[(field, value)])
        for incident_id in sorted(candidate_ids):
            incident = incidents[incident_id]
            comparisons = []
            for member in incident["events"]:
                member_context = member["context"]
                shared = sorted(
                    field for field in context.keys() & member_context.keys()
                    if context[field] == member_context[field]
                )
                if not shared:
                    continue
                member_time = member["parsed_timestamp"]
                if current_time is not None and member_time is not None:
                    delta = abs((current_time - member_time).total_seconds())
                    if delta > time_window_seconds:
                        continue
                    comparisons.append((len(shared), [f"shared_{field}" for field in shared] + ["within_time_window"]))
                else:
                    comparisons.append((len(shared), [f"shared_{field}" for field in shared] + ["timestamp_unavailable"]))
            if comparisons:
                score, reasons = max(comparisons, key=lambda item: item[0])
                if score > best_score:
                    best = incident
                    best_score = score
                    best_reasons = reasons
        member = {
            "source_reference": record.get("source_reference", {"source_record_index": index}),
            "observable_event": observable,
            "context": context,
            "parsed_timestamp": current_time,
            "relationship_inferred": best is not None,
            "relationship_reasons": best_reasons,
        }
        if best is None:
            incident = {
                "incident_id": f"INC-{len(incidents) + 1:05d}",
                "relationship_type": "observable_context_and_time_window",
                "inference_disclaimer": "Inferred grouping, not a confirmed attack or ground truth.",
                "events": [member],
            }
            incidents.append(incident)
            selected_incident_id = len(incidents) - 1
        else:
            best["events"].append(member)
            selected_incident_id = incidents.index(best)
        for field, value in context.items():
            context_index[(field, value)].add(selected_incident_id)

    for incident in incidents:
        timestamps = [member["parsed_timestamp"] for member in incident["events"] if member["parsed_timestamp"] is not None]
        incident["event_count"] = len(incident["events"])
        incident["start_timestamp"] = min(timestamps).isoformat() if timestamps else "UNKNOWN_TIMESTAMP"
        incident["end_timestamp"] = max(timestamps).isoformat() if timestamps else "UNKNOWN_TIMESTAMP"
        for member in incident["events"]:
            member.pop("parsed_timestamp", None)
            member.pop("context", None)
    return incidents
