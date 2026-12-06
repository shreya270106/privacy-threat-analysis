import re
import hashlib
import hmac
import os
from datetime import datetime


class PrivacyTransformer:

    def __init__(self, secret_key: bytes | str | None = None):
        # Consistent mappings across the entire dataset
        self.actor_map = {}
        self.ip_map = {}
        self.secret_key = (secret_key.encode("utf-8") if isinstance(secret_key, str) else secret_key) or os.urandom(32)

    def _pseudonym(self, namespace, value):
        digest = hmac.new(self.secret_key, f"{namespace}:{value}".encode(), hashlib.sha256).hexdigest()[:16]
        return f"{namespace.upper()}_{digest}"

    # =========================================================
    # L1 — PSEUDONYMIZATION
    # =========================================================

    def pseudonymize_actor(self, actor):
        """Replace actor with a consistent pseudonym."""

        if actor in [None, "", "N/A"]:
            return "N/A"

        if actor not in self.actor_map:
            self.actor_map[actor] = self._pseudonym("user", actor)

        return self.actor_map[actor]

    def pseudonymize_ip(self, ip):
        """Replace IP with a consistent pseudonym."""

        if ip in [None, "", "0.0.0.0"]:
            return "UNKNOWN_IP"

        if ip not in self.ip_map:
            self.ip_map[ip] = self._pseudonym("ip", ip)

        return self.ip_map[ip]

    # =========================================================
    # L2 — MASKING
    # =========================================================

    def mask_actor(self, actor):
        """Mask actor identity."""

        if actor in [None, "", "N/A"]:
            return "N/A"

        return "USER_***"

    def mask_ip(self, ip):
        """Mask the last two octets of an IPv4 address."""

        if not ip or ip in ["0.0.0.0"]:
            return "UNKNOWN_IP"

        parts = ip.split(".")

        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.*.*"

        return "MASKED_IP"

    # =========================================================
    # TIMESTAMP GENERALIZATION
    # =========================================================

    def generalize_timestamp(self, timestamp, level):
        """
        L2 → minute precision
        L3 → hour precision
        """

        try:
            dt = datetime.fromisoformat(
                timestamp.replace("Z", "+00:00")
            )

            if level == 2:
                dt = dt.replace(
                    second=0,
                    microsecond=0
                )

            elif level == 3:
                dt = dt.replace(
                    minute=0,
                    second=0,
                    microsecond=0
                )

            return dt.strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )

        except (ValueError, AttributeError):
            return timestamp

    # =========================================================
    # ACTION GENERALIZATION
    # =========================================================

    def categorize_action(self, action):

        if not action:
            return "UNKNOWN_ACTION"

        action_upper = action.upper()

        # System commands
        if action_upper.startswith("COMMAND="):
            return "SYSTEM_COMMAND"

        # Login/authentication
        if "LOGIN" in action_upper or action_upper in {"ACCOUNT_LOCKOUT", "REPEATED_LOGIN_FAILURES"}:
            return "AUTHENTICATION"

        if action_upper in {"SENSITIVE_PATH_PROBE", "REPEATED_404_REQUESTS", "MULTIPLE_CONNECTION_ATTEMPTS"}:
            return "WEB_RECONNAISSANCE"

        if action_upper == "DATA_EXFILTRATION_ALERT":
            return "SENSITIVE_RESOURCE_ACCESS"

        if "SUDO" in action_upper or "SU/" in action_upper:
            return "PRIVILEGED_ACCESS"

        # File access
        if "/FILES/" in action_upper:
            return "FILE_ACCESS"

        # Sensitive resources
        if (
            "SHADOW" in action_upper
            or "PASSWD" in action_upper
            or "EXPORT_DB" in action_upper
        ):
            return "SENSITIVE_RESOURCE_ACCESS"

        # General web access
        if action_upper.startswith("GET "):
            return "WEB_ACCESS"

        # Network connection
        if action_upper.startswith("CONNECT"):
            return "NETWORK_CONNECTION"

        return "OTHER_ACTION"

    # =========================================================
    # L3 ACTOR GENERALIZATION
    # =========================================================

    def generalize_actor(self, actor):

        if actor in [None, "", "N/A"]:
            return "N/A"

        return "USER"

    # =========================================================
    # L3 IP GENERALIZATION
    # =========================================================

    def generalize_ip(self, ip):

        if not ip or ip == "0.0.0.0":
            return "UNKNOWN_NETWORK"

        parts = ip.split(".")

        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.0.0/16"

        return "GENERALIZED_NETWORK"

    # =========================================================
    # RESULT GENERALIZATION
    # =========================================================

    def categorize_result(self, result):

        if result in ["SUCCESS", "ALLOW"]:
            return "SUCCESSFUL"

        if result in ["FAILED", "DENIED"]:
            return "UNSUCCESSFUL"

        if result == "BLOCKED":
            return "UNSUCCESSFUL"

        if result == "DETECTED":
            return "DETECTED"

        return "UNKNOWN_RESULT"

    # =========================================================
    # ATTACK TYPE GENERALIZATION
    # =========================================================

    def categorize_attack(self, attack_type):

        if attack_type == "NONE":
            return "NONE"

        if attack_type == "BRUTE_FORCE":
            return "AUTH_ATTACK"

        if attack_type == "WEB_RECON":
            return "WEB_ATTACK"

        if attack_type == "DATA_EXFILTRATION":
            return "DATA_ATTACK"

        return "OTHER_ATTACK"
