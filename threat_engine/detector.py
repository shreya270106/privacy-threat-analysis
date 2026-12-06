"""Privacy-aware rule-based threat detection.

Predictions are based only on observable event fields.  Ground-truth and
identity fields (``is_attack``, ``attack_type``, ``label``, ``scenario``,
``event_id`` and ``episode_id``) are intentionally ignored.
"""


_AUTH_ACTIONS = {
    "LOGIN",
    "LOGIN_ATTEMPT",
    "AUTHENTICATION",
    "REPEATED_LOGIN_FAILURES",
    "ACCOUNT_LOCKOUT",
    "REMOTE_LOGIN",
}
_WEB_ACTIONS = {
    "PATH_PROBE",
    "WEB_REQUEST",
    "WEB_ACCESS",
    "WEB_RECONNAISSANCE",
    "SENSITIVE_PATH_PROBE",
    "REPEATED_404_REQUESTS",
    "MULTIPLE_CONNECTION_ATTEMPTS",
}
_TRANSFER_ACTIONS = {
    "FILE_TRANSFER",
    "OUTBOUND_TRANSFER",
}


def _observable_source_domain(log):
    """Return a detector context derived from observable event semantics.

    Some handoff datasets omit ``source_type``.  This fallback uses only the
    action (and an explicitly supplied source type when it is a known domain)
    to restore detector context.  It never reads labels, scenario names, or
    identifiers, and it does not itself imply that an event is malicious.
    """

    explicit = str(log.get("source_type", "")).upper()
    known_domains = {"AUTH", "WEB_ACCESS", "NETWORK", "FILE_DOWNLOAD", "THREAT"}
    if explicit in known_domains:
        return explicit

    action = str(log.get("action", "")).upper()
    if action in _AUTH_ACTIONS or "LOGIN_ATTEMPT" in action:
        return "AUTH"
    if action in _WEB_ACTIONS or action.startswith("GET "):
        return "WEB_ACCESS"
    if action in _TRANSFER_ACTIONS:
        return "FILE_DOWNLOAD"
    return explicit or "UNKNOWN"


def infer_source_domain(log):
    """Return the observable domain and the reason used for inference."""

    explicit = str(log.get("source_type", "")).upper()
    if explicit in {"AUTH", "WEB_ACCESS", "NETWORK", "FILE_DOWNLOAD", "THREAT"}:
        return explicit, "explicit_source_type"
    action = str(log.get("action", "")).upper()
    if action in _AUTH_ACTIONS or "LOGIN_ATTEMPT" in action:
        return "AUTH", "action_mapping"
    if action in _WEB_ACTIONS or action.startswith("GET "):
        return "WEB_ACCESS", "action_mapping"
    if action in _TRANSFER_ACTIONS:
        return "FILE_DOWNLOAD", "action_mapping"
    return explicit or "UNKNOWN", "insufficient_observable_domain_evidence"


def detect_attack(log):
    """
    Detect the likely attack type for a single log record.

    Returns:
        BRUTE_FORCE
        WEB_RECON
        DATA_EXFILTRATION
        NONE
    """

    source_type = _observable_source_domain(log)
    action = str(log.get("action", "")).upper()
    result = str(log.get("result", "")).upper()

    resource_details = log.get("resource_details", {})

    if not isinstance(resource_details, dict):
        resource_details = {}

    action_lower = action.lower()

    user_agent = str(
        resource_details.get("user_agent", "")
    ).lower()
    event_type = str(resource_details.get("event_type", "")).upper()

    # =========================================================
    # 1. BRUTE FORCE
    # =========================================================

    # Detailed representation: L0 / L1
    if (
        source_type == "AUTH"
        and (
            "LOGIN_ATTEMPT" in action
            or action in {"REPEATED_LOGIN_FAILURES", "ACCOUNT_LOCKOUT"}
            or (action == "LOGIN" and result in {"FAILED", "UNSUCCESSFUL", "DETECTED", "BLOCKED"})
        )
        and result in {"FAILED", "UNSUCCESSFUL", "DETECTED", "BLOCKED", "UNKNOWN_RESULT"}
    ):
        return "BRUTE_FORCE"

    # Generalized representation: L2 / L3
    #
    # L2 uses:
    #     AUTHENTICATION + FAILED
    #
    # L3 uses:
    #     AUTHENTICATION + UNSUCCESSFUL
    #
    # Both represent unsuccessful authentication activity.
    if (
        source_type == "AUTH"
        and action == "AUTHENTICATION"
        and (not event_type or event_type in {"REPEATED_LOGIN_FAILURES", "ACCOUNT_LOCKOUT"})
        and result in {"FAILED", "UNSUCCESSFUL", "DETECTED", "BLOCKED", "UNKNOWN_RESULT"}
    ):
        return "BRUTE_FORCE"

    # =========================================================
    # 2. WEB RECONNAISSANCE
    # =========================================================

    # Detailed representation: L0 / L1
    if (
        source_type in {"WEB_ACCESS", "NETWORK"}
        and (
            "/etc/passwd" in action_lower
            or "traversal" in action_lower
            or "sqlmap" in user_agent
            or action in {"WEB_RECONNAISSANCE", "SENSITIVE_RESOURCE_ACCESS", "SENSITIVE_PATH_PROBE", "REPEATED_404_REQUESTS", "MULTIPLE_CONNECTION_ATTEMPTS"}
        )
    ):
        return "WEB_RECON"

    # Handoff-schema fallback: a path probe with an explicit negative web
    # outcome is suspicious, while a generic web request is not.
    if (
        source_type == "WEB_ACCESS"
        and action == "PATH_PROBE"
        and result in {"NOT_FOUND", "REJECTED", "DENIED", "BLOCKED", "UNSUCCESSFUL"}
    ):
        return "WEB_RECON"

    # We deliberately do NOT classify generic WEB_ACCESS
    # as an attack because L2/L3 remove the exact resource
    # information needed to identify reconnaissance reliably.

    # =========================================================
    # 3. DATA EXFILTRATION
    # =========================================================

    sensitive_resources = [
        "/api/v1/export_db",
        "/admin/shadow.bak",
        "/downloads/confidential_report.pdf",
    ]

    # Detailed representation: L0 / L1
    if (
        source_type in {"FILE_DOWNLOAD", "THREAT"}
        and result in {"SUCCESS", "SUCCESSFUL", "DETECTED", "UNKNOWN_RESULT"}
        and any(
            resource in action_lower
            for resource in sensitive_resources
        )
        or (source_type == "THREAT" and action == "DATA_EXFILTRATION_ALERT" and result in {"SUCCESS", "SUCCESSFUL", "DETECTED", "UNKNOWN_RESULT"})
    ):
        return "DATA_EXFILTRATION"

    # Handoff-schema fallback: a transfer explicitly flagged by the source
    # system is defensible evidence; ordinary transfers remain NONE.
    if (
        source_type == "FILE_DOWNLOAD"
        and action in _TRANSFER_ACTIONS
        and result in {"FLAGGED", "DETECTED", "BLOCKED"}
    ):
        return "DATA_EXFILTRATION"

    # Generalized representation: L2 / L3
    #
    # Only the explicit sensitive-resource category is
    # treated as data exfiltration.
    if (
        action == "SENSITIVE_RESOURCE_ACCESS"
        and result in {"SUCCESS", "SUCCESSFUL", "DETECTED", "UNKNOWN_RESULT"}
    ):
        return "DATA_EXFILTRATION"

    # =========================================================
    # No detected attack
    # =========================================================

    return "NONE"


def detect_event(log):
    """Return an explainable detector result without exposing ground truth."""

    prediction = detect_attack(log)
    domain, domain_reason = infer_source_domain(log)
    action = str(log.get("action", "")).strip().upper()
    result = str(log.get("result", "")).strip().upper()
    if prediction != "NONE":
        rule = {
            "BRUTE_FORCE": "failed_authentication",
            "WEB_RECON": "negative_path_probe_or_sensitive_web_evidence",
            "DATA_EXFILTRATION": "flagged_or_sensitive_transfer",
        }[prediction]
        return {
            "prediction": prediction,
            "status": "detected",
            "rule": rule,
            "source_domain": domain,
            "source_domain_reason": domain_reason,
            "evidence": {"action": action, "result": result},
        }
    missing = []
    if not action or action in {"UNKNOWN", "UNKNOWN_ACTION"}:
        missing.append("action")
    if not result or result in {"UNKNOWN", "UNKNOWN_RESULT"}:
        missing.append("result")
    status = "insufficient_evidence" if domain == "UNKNOWN" or missing else "no_rule_match"
    return {
        "prediction": "NONE",
        "status": status,
        "rule": None,
        "source_domain": domain,
        "source_domain_reason": domain_reason,
        "missing_observable_fields": missing,
        "evidence": {"action": action, "result": result},
    }
