# Schema Mapping Documentation

## Canonical fields

The mapper supports these canonical fields where present:

`event_id`, `timestamp`, `actor`, `source_ip`, `destination_ip`,
`source_domain`/`source_type`, `action`, `result`, `severity`,
`event_category`, `destination_port`, `bytes_out`, `resource_details`,
`label`, `is_attack`, and `attack_type`.

Source headers are normalized by trimming whitespace, lowercasing, and replacing
non-alphanumeric runs with underscores. Common aliases include:

| Canonical | Examples |
|---|---|
| timestamp | timestamp, time, event_time, datetime |
| actor | actor, user, username, actor_id |
| source_ip | source_ip, src_ip, client_ip, remote_addr |
| destination_ip | destination_ip, dst_ip, target_ip |
| action | action, event, operation, activity, event_type |
| result | result, outcome, decision |
| severity | severity, priority, risk_level |
| label | label, ground_truth, target, malicious |

## Explicit mappings and ambiguity

`UniversalIngestionEngine.ingest`, `ingest_file`, and `ingest_detailed` accept
`field_mapping={canonical: source_name}`. Explicit mappings take precedence.

Ambiguous mappings are reported in `mapping_ambiguities` and are not silently
selected. `status` is intentionally not auto-interpreted as an outcome because
its semantics are source-dependent; map it explicitly when appropriate.

## Provenance and preservation

Every normalized record contains a `provenance` mapping from canonical field to
the source field that supplied it. Unrecognized source fields are retained in
`additional_attributes`. Mapping/validation issues are recorded in
`quality_issues`. The ingestion report aggregates mappings, unknown fields,
ambiguities, quality warnings, and unknown-domain counts.

## Missing and invalid values

Missing timestamps use the deterministic sentinel `UNKNOWN_TIMESTAMP` and a
`missing_timestamp` quality issue. Invalid timestamps retain their source text
and receive an `invalid_timestamp` issue. Invalid source or destination IPs
are rejected by the adapter in strict mode and counted as errors in permissive
mode. Missing labels are `UNKNOWN_LABEL` with state `missing`; unknown explicit
labels remain visible as unsupported labels and are never converted to normal.
