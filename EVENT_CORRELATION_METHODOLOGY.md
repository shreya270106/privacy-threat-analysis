# Event Correlation Methodology

`threat_engine.correlation.correlate_events()` provides lightweight investigation grouping. It uses only observable normalized fields:

- timestamp, when valid;
- actor, source IP, destination IP and source domain/type when present;
- source references attached during ingestion.

Events are related when they share an exact usable observable context value and are within the configured time window. Events without timestamps can be related only through shared observable context; records with no usable context are not grouped together. Ground-truth fields, scenario names, episode IDs and event IDs are excluded from the correlation snapshot.

Every group is labelled as an inferred relationship and includes the shared-field/time-window rationale. A group is not a confirmed attack, and correlation does not alter detector predictions or ground truth.

The dashboard exposes the time window, group count, timeline summary and JSON export. Source references remain attached to each event in the exported investigation timeline.
