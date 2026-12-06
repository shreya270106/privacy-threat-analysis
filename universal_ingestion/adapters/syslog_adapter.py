
import re
from datetime import datetime, timezone
from pathlib import Path

from universal_ingestion.schema import NormalizedLog


class SyslogAdapter:
    """
    Parses a practical subset of RFC 3164-style Syslog messages.
    """

    SYSLOG_PATTERN = re.compile(
        r"^<(?P<priority>\d+)>"
        r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(?P<hostname>\S+)\s+"
        r"(?P<process>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*"
        r"(?P<message>.*)$"
    )

    FAILED_LOGIN_PATTERN = re.compile(
        r"Failed password for (?:invalid user )?(?P<actor>\S+) "
        r"from (?P<ip>\d+\.\d+\.\d+\.\d+)",
        re.IGNORECASE,
    )

    SUCCESS_LOGIN_PATTERN = re.compile(
        r"Accepted \S+ for (?P<actor>\S+) from "
        r"(?P<ip>\d+\.\d+\.\d+\.\d+)",
        re.IGNORECASE,
    )
    RFC5424_PATTERN = re.compile(r"^<(?P<priority>\d+)>(?P<version>\d+)\s+(?P<timestamp>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<proc>\S+)\s+(?P<msgid>\S+)\s+-\s+(?P<body>.*)$")

    @staticmethod
    def read_file(file_path: str, strict: bool = True, field_mapping: dict[str, str] | None = None, reference_year: int | None = None) -> list[NormalizedLog]:
        SyslogAdapter.LAST_ERRORS = []
        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                f"Syslog file not found: {file_path}"
            )

        logs = []

        # utf-8-sig automatically removes a UTF-8 BOM if present.
        with path.open("r", encoding="utf-8-sig") as file:
            for line_number, line in enumerate(file, start=1):
                clean_line = line.strip()

                if not clean_line:
                    continue

                try:
                    logs.append(
                        SyslogAdapter.normalize_record(clean_line, field_mapping=field_mapping, reference_year=reference_year)
                    )
                except (ValueError, OverflowError) as exc:
                    if not strict:
                        SyslogAdapter.LAST_ERRORS.append(f"line {line_number}: {exc}")
                        continue
                    raise ValueError(
                        f"Invalid Syslog record at line "
                        f"{line_number}: {exc}"
                    ) from exc

        return logs

    @staticmethod
    def normalize_record(line: str, field_mapping: dict[str, str] | None = None, reference_year: int | None = None) -> NormalizedLog:
        # Also handle BOM if the record is passed directly.
        line = line.strip().lstrip("\ufeff")

        rfc5424 = SyslogAdapter.RFC5424_PATTERN.match(line)
        if rfc5424:
            data = rfc5424.groupdict()
            pairs = dict(re.findall(r'(\w+)="([^"]*)"', data["body"]))
            message = pairs.get("message", data["body"])
            mapped = {
                "event_id": pairs.get("event_id", ""),
                "timestamp": data["timestamp"],
                "source_type": pairs.get("category", "SYSLOG"),
                "event_type": pairs.get("event_type", data["app"]),
                "username": pairs.get("username", "N/A"),
                "source_ip": pairs.get("source_ip", "N/A"),
                "outcome": pairs.get("outcome", "UNKNOWN"),
                "attack_label": pairs.get("attack_label", "NONE"),
                "message": message,
                "resource_details": pairs,
            }
            normalized = NormalizedLog.from_mapping(mapped, source_format="syslog", field_mapping=field_mapping)
            normalized.resource_details["original_timestamp"] = data["timestamp"]
            normalized.provenance.setdefault("timestamp", "syslog.timestamp")
            return normalized

        match = SyslogAdapter.SYSLOG_PATTERN.match(line)

        if not match:
            raise ValueError(
                "Unsupported Syslog message format."
            )

        data = match.groupdict()

        timestamp_text = data["timestamp"]
        if reference_year is not None and not isinstance(reference_year, int):
            raise ValueError("reference_year must be an integer when provided")
        timestamp_quality = []
        if reference_year is None:
            parsed_timestamp = "UNKNOWN_TIMESTAMP"
            timestamp_quality.append("missing_year_timestamp:reference_year_required")
        else:
            try:
                parsed_timestamp = datetime.strptime(
                    f"{reference_year} {timestamp_text}",
                    "%Y %b %d %H:%M:%S",
                ).replace(tzinfo=timezone.utc).isoformat()
            except ValueError as exc:
                raise ValueError(f"invalid_syslog_timestamp:{timestamp_text}:{exc}") from exc

        message = data["message"]
        process = data["process"]

        actor = "N/A"
        source_ip = "N/A"
        result = "UNKNOWN"
        action = message
        is_attack = False
        attack_type = "NONE"

        failed_login = SyslogAdapter.FAILED_LOGIN_PATTERN.search(
            message
        )

        successful_login = SyslogAdapter.SUCCESS_LOGIN_PATTERN.search(
            message
        )

        if failed_login:
            actor = failed_login.group("actor")
            source_ip = failed_login.group("ip")
            action = "LOGIN_FAILED"
            result = "FAILED"
            is_attack = True
            attack_type = "BRUTE_FORCE"

        elif successful_login:
            actor = successful_login.group("actor")
            source_ip = successful_login.group("ip")
            action = "LOGIN_SUCCESS"
            result = "SUCCESS"

        return NormalizedLog(
            event_id="",
            source_type="SYSLOG",
            timestamp=parsed_timestamp,
            actor=actor,
            source_ip=source_ip,
            action=action,
            resource_details={
                "hostname": data["hostname"],
                "process": process,
                "process_id": data["pid"],
                "priority": int(data["priority"]),
                "message": message,
                "original_timestamp": timestamp_text,
            },
            result=result,
            is_attack=is_attack,
            attack_type=attack_type,
            raw_event=line,
            source_format="syslog",
            provenance={
                "timestamp": "syslog.timestamp",
                "source_type": "syslog.hostname",
                "message": "syslog.message",
            },
            quality_issues=timestamp_quality,
        )
    LAST_ERRORS = []
