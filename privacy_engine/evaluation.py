from collections import Counter
import re
from datetime import datetime


SENSITIVE = re.compile(r"(raw|password|passwd|secret|token|credential|authorization|cookie|api[_-]?key|private[_-]?key)", re.I)


def _flatten(value, prefix=""):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from _flatten(child, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, list):
        for child in value:
            yield from _flatten(child, prefix)
    else:
        yield prefix, value


QUASI_IDENTIFIER_FIELDS = ("actor", "source_ip", "destination_ip", "timestamp", "action")
ATTRIBUTE_FIELDS = ("actor", "source_ip", "destination_ip", "timestamp", "action", "result", "attack_type", "resource_details")


def _missing(value):
    return "<MISSING>" if value is None or str(value).lower() in {"", "none", "nan", "nat"} else value


def _equivalence_diagnostics(records, k):
    keys = [tuple(_missing(record.get(field)) for field in QUASI_IDENTIFIER_FIELDS) for record in records]
    counts = Counter(keys)
    violating_classes = {key for key, count in counts.items() if count < k}
    violating_records = sum(counts[key] for key in violating_classes)
    return {
        "fields": list(QUASI_IDENTIFIER_FIELDS),
        "k": k,
        "equivalence_classes": len(counts),
        "violating_equivalence_classes": len(violating_classes),
        "violating_records": violating_records,
        "compliant_records": len(records) - violating_records,
        "missing_values_in_quasi_identifiers": sum(1 for key in keys if any(value == "<MISSING>" for value in key)),
    }


def privacy_metrics(records, level="L0", k=3):
    if not records:
        return {"level": level, "records": 0, "identifier_exposure": 0, "suppression_rate": 0.0, "k_anonymity": {"k": k, "compliant": 0, "violations": 0}}
    sensitive_fields = sum(1 for record in records for key, _ in _flatten(record) if SENSITIVE.search(key))
    def exposed(record):
        for key, value in _flatten(record):
            key_text = key.rsplit(".", 1)[-1].lower()
            text = str(value)
            if key_text in {"actor", "user", "username", "actor_id", "user_id"}:
                if text not in {"", "N/A", "USER", "[REDACTED]", "USER_***"} and not text.startswith("USER_"):
                    return True
            if key_text in {"source_ip", "destination_ip", "src_ip", "dst_ip", "client_ip", "remote_addr"}:
                if text not in {"", "N/A", "UNKNOWN_IP", "UNKNOWN_NETWORK", "[REDACTED]"} and not text.startswith("IP_") and "*" not in text and not text.endswith("/16"):
                    return True
        return False
    direct = sum(1 for record in records if exposed(record))
    kdiag = _equivalence_diagnostics(records, k)
    return {"level": level, "records": len(records), "direct_identifier_exposure_records": direct, "quasi_identifier_exposure_records": kdiag["violating_records"], "nested_sensitive_fields": sensitive_fields, "suppression_rate": sum(1 for r in records if "[REDACTED]" in str(r)) / len(records), "k_anonymity": kdiag, "guarantee": "empirical indicator; no formal differential-privacy guarantee"}


def information_loss(baseline, protected):
    """Empirical field-change rate; it is not an information-theoretic guarantee."""
    if not baseline:
        return 0.0
    fields = ["actor", "source_ip", "destination_ip", "timestamp", "action", "result", "attack_type", "resource_details"]
    changes = sum(1 for left, right in zip(baseline, protected) for field in fields if left.get(field) != right.get(field))
    return changes / (len(baseline) * len(fields))


def granular_information_loss(baseline, protected):
    """Report observed per-attribute changes; this is not a formal entropy metric."""
    total = len(baseline)
    if total == 0:
        return {"records": 0, "attributes": {}, "timestamp_generalization_records": 0, "ip_network_generalization_records": 0, "categorical_generalization_records": 0, "suppressed_records": 0}
    attributes = {}
    for field in ATTRIBUTE_FIELDS:
        changed = sum(1 for left, right in zip(baseline, protected) if _missing(left.get(field)) != _missing(right.get(field)))
        attributes[field] = {"changed_records": changed, "retained_records": total - changed, "change_rate": changed / total}
    timestamp_changes = attributes["timestamp"]["changed_records"]
    ip_changes = sum(1 for left, right in zip(baseline, protected) if _missing(left.get("source_ip")) != _missing(right.get("source_ip")) or _missing(left.get("destination_ip")) != _missing(right.get("destination_ip")))
    categorical_changes = attributes["action"]["changed_records"] + attributes["result"]["changed_records"] + attributes["attack_type"]["changed_records"]
    suppressed = sum(1 for record in protected if "[REDACTED]" in str(record) or any(_missing(record.get(field)) == "<MISSING>" for field in ATTRIBUTE_FIELDS))
    return {"records": total, "attributes": attributes, "timestamp_generalization_records": timestamp_changes, "ip_network_generalization_records": ip_changes, "categorical_generalization_records": categorical_changes, "suppressed_records": suppressed, "suppression_rate": suppressed / total, "definition": "Observed field changes between aligned normalized records; not an information-theoretic or formal privacy guarantee."}


def compare_privacy_levels(levels, k=3):
    baseline = levels.get("L0", [])
    output = {}
    for level, records in levels.items():
        metrics = privacy_metrics(records, level, k=k)
        metrics["information_loss"] = information_loss(baseline, records)
        metrics["granular_information_loss"] = granular_information_loss(baseline, records)
        metrics["utility_retention_indicator"] = 1.0 - metrics["information_loss"]
        output[level] = metrics
    return output
