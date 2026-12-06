"""Evidence hashing, manifests, and non-authenticating verification helpers."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any


SCHEMA_MAPPING_VERSION = "canonical-schema-v2"


def sha256_file(file_path: str | Path, chunk_size: int = 1024 * 1024) -> str:
    """Return the SHA-256 digest of a file without modifying it."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_source_manifest(
    file_path: str | Path,
    detected_format: str,
    field_mapping: dict[str, str] | None = None,
    processing_config: dict[str, Any] | None = None,
    transformation_sequence: list[str] | None = None,
) -> dict[str, Any]:
    """Create a manifest describing imported evidence and processing context.

    A digest detects changes after import; it is not a proof of authenticity,
    provenance, custody, or immutable storage.
    """
    path = Path(file_path)
    stat = path.stat()
    return {
        "original_filename": path.name,
        "source_path_at_import": str(path),
        "sha256": sha256_file(path),
        "file_size_bytes": stat.st_size,
        "import_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "detected_format": detected_format,
        "schema_mapping_version": SCHEMA_MAPPING_VERSION,
        "field_mapping": field_mapping or {},
        "processing_config": processing_config or {},
        "transformation_sequence": transformation_sequence or [
            "source_evidence_preserved",
            "ingestion_and_canonical_normalization",
        ],
        "integrity_scope": "change detection only; not authenticity or immutability proof",
    }


def verify_source_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Check whether the manifest's source file still matches its digest."""
    path = Path(manifest.get("source_path_at_import", ""))
    if not path.exists() or not path.is_file():
        return {
            "exists": False,
            "unchanged": False,
            "current_sha256": None,
            "expected_sha256": manifest.get("sha256"),
        }
    current = sha256_file(path)
    return {
        "exists": True,
        "unchanged": current == manifest.get("sha256"),
        "current_sha256": current,
        "expected_sha256": manifest.get("sha256"),
        "current_file_size_bytes": path.stat().st_size,
        "expected_file_size_bytes": manifest.get("file_size_bytes"),
    }


def save_manifest(manifest: dict[str, Any], output_path: str | Path) -> None:
    """Write a manifest as a new report file, never as source evidence."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
