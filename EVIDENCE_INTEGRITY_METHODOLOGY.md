# Evidence Integrity Methodology

The ingestion engine creates a source manifest for each imported file. It records the original filename, source path at import, file size, UTC import time, detected format, schema-mapping version, field mapping, processing configuration and transformation sequence.

The manifest contains a SHA-256 digest calculated by streaming the original file. `verify_source_manifest()` recalculates the digest and reports whether the file exists and is unchanged.

Each normalized record receives a source reference containing the source filename, adapter format and one-based source record index. The original `raw_event` is retained in normalized in-memory objects but is excluded from analytical privacy outputs.

The digest is a change-detection mechanism only. It does not prove authenticity, chain of custody, trusted origin, or immutable storage. The project does not overwrite imported source evidence.

Example:

```python
from universal_ingestion.ingestion_engine import UniversalIngestionEngine
from evidence_integrity import verify_source_manifest

report = UniversalIngestionEngine().ingest_detailed("data/security_events.csv")
print(report.evidence_manifest)
print(verify_source_manifest(report.evidence_manifest))
```

Privacy outputs record the selected level and transformation sequence in downstream reports. L0 remains explicitly unprotected.
