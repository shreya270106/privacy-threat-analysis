import copy
import json
import re

from .transformations import PrivacyTransformer


class PrivacyEngine:

    def __init__(self, secret_key=None):
        self.transformer = PrivacyTransformer(secret_key=secret_key)

    @staticmethod
    def sanitize_record(record):
        """Remove secrets and direct identifiers recursively from analytical copies."""
        sensitive = re.compile(r"(raw|password|passwd|secret|token|credential|authorization|cookie|api[_-]?key|private[_-]?key)", re.I)
        def clean(value, key=""):
            if sensitive.search(key):
                return "[REDACTED]"
            if isinstance(value, dict):
                return {k: clean(v, str(k)) for k, v in value.items() if not sensitive.search(str(k))}
            if isinstance(value, list):
                return [clean(v, key) for v in value]
            return value
        return clean(copy.deepcopy(record))

    def generalize_resource_details(self, details, level):
        """Generalize metadata while preserving fields useful to detection."""
        if not isinstance(details, dict):
            return {}
        result = {}
        suppressed_l3 = {"scenario_id", "episode_id", "message", "destination_port", "user_agent", "tty", "process_id"}
        for key, value in details.items():
            key_text = str(key).lower()
            if level >= 3 and (key_text in suppressed_l3 or "token" in key_text or "password" in key_text or "secret" in key_text):
                continue
            if key_text == "destination_ip":
                if level >= 3:
                    value = self.transformer.generalize_ip(value)
                elif level == 2:
                    value = self.transformer.mask_ip(value)
            if isinstance(value, dict):
                value = self.generalize_resource_details(value, level)
            result[key] = value
        return result

    # =========================================================
    # L0 — RAW
    # =========================================================

    def apply_l0(self, logs):
        """
        L0 keeps the normalized logs unchanged.
        A deep copy is returned so the original data
        is never modified.
        """

        return copy.deepcopy(logs)

    # =========================================================
    # L1 — LOW PRIVACY
    # =========================================================

    def apply_l1(self, logs):
        """
        L1 applies pseudonymization to direct identifiers.
        """

        transformed = []

        for log in logs:

            record = copy.deepcopy(log)

            record["actor"] = (
                self.transformer.pseudonymize_actor(
                    record["actor"]
                )
            )

            record["source_ip"] = (
                self.transformer.pseudonymize_ip(
                    record["source_ip"]
                )
            )

            transformed.append(record)

        return transformed

    # =========================================================
    # L2 — MEDIUM PRIVACY
    # =========================================================

    def apply_l2(self, logs):
        """
        L2 applies masking and partial generalization.
        """

        transformed = []

        for log in logs:

            record = copy.deepcopy(log)

            # Mask direct identifiers
            record["actor"] = (
                self.transformer.mask_actor(
                    record["actor"]
                )
            )

            record["source_ip"] = (
                self.transformer.mask_ip(
                    record["source_ip"]
                )
            )

            # Reduce timestamp precision
            record["timestamp"] = (
                self.transformer.generalize_timestamp(
                    record["timestamp"],
                    level=2
                )
            )

            # Generalize detailed actions
            record["action"] = (
                self.transformer.categorize_action(
                    record["action"]
                )
            )

            record["resource_details"] = self.generalize_resource_details(
                record.get("resource_details", {}), level=2
            )

            transformed.append(record)

        return transformed

    # =========================================================
    # L3 — HIGH PRIVACY
    # =========================================================

    def apply_l3(self, logs):
        """
        L3 applies strong generalization.
        """

        transformed = []

        for log in logs:

            record = copy.deepcopy(log)

            # Generalize actor
            record["actor"] = (
                self.transformer.generalize_actor(
                    record["actor"]
                )
            )

            # Generalize IP to network
            record["source_ip"] = (
                self.transformer.generalize_ip(
                    record["source_ip"]
                )
            )

            # Reduce timestamp to hour
            record["timestamp"] = (
                self.transformer.generalize_timestamp(
                    record["timestamp"],
                    level=3
                )
            )

            # Generalize action
            record["action"] = (
                self.transformer.categorize_action(
                    record["action"]
                )
            )

            # Generalize result
            record["result"] = (
                self.transformer.categorize_result(
                    record["result"]
                )
            )

            # Generalize attack type
            record["attack_type"] = (
                self.transformer.categorize_attack(
                    record["attack_type"]
                )
            )

            record["resource_details"] = self.generalize_resource_details(
                record.get("resource_details", {}), level=3
            )

            transformed.append(record)

        return transformed

    # =========================================================
    # SAVE OUTPUT
    # =========================================================

    @staticmethod
    def save_json(logs, filepath):

        with open(
            filepath,
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(
                logs,
                f,
                indent=2
            )

        print(
            f"Saved {len(logs)} records → {filepath}"
        )


# =============================================================
# MAIN EXECUTION
# =============================================================

if __name__ == "__main__":

    from .log_parser import LogParser

    parser = LogParser()

    logs = parser.parse_file(
        "data/raw_logs.json"
    )

    print(
        f"Loaded {len(logs)} normalized logs."
    )

    engine = PrivacyEngine()

    # Generate all privacy levels

    l0 = engine.apply_l0(logs)
    l1 = engine.apply_l1(logs)
    l2 = engine.apply_l2(logs)
    l3 = engine.apply_l3(logs)

    # Save outputs

    engine.save_json(
        l0,
        "output/L0_raw.json"
    )

    engine.save_json(
        l1,
        "output/L1_low.json"
    )

    engine.save_json(
        l2,
        "output/L2_med.json"
    )

    engine.save_json(
        l3,
        "output/L3_high.json"
    )

    print("\nPrivacy Engine completed successfully.")
