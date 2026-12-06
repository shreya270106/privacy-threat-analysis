# Public Dataset Compatibility Report

No external dataset was downloaded or evaluated in this environment. The project preserves the supplied 100,000-record benchmark separately.

## CICIDS2017

Official source: [Canadian Institute for Cybersecurity CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).

The adapter configuration recognizes flow ID, timestamp, source/destination IP and port, protocol and `Label`. `BENIGN` maps to binary normal; other labels remain attack candidates and must be reviewed for explicit multiclass mappings. Flow ID and endpoint identity fields are excluded from model features. The preferred protocol is time-aware or flow/session-aware splitting; random row splitting is not accepted as evidence of generalization.

The dataset was not present locally, so no performance claim is made.

## UNSW-NB15

Official source: [UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset).

The adapter configuration recognizes `id`, `Stime`, `srcip`, `dstip`, `sport`, `dsport`, `proto`, `label`, and `attack_cat`. The documented binary mapping is `0 -> normal`, `1 -> attack`; attack categories remain separate. ID and endpoint identity fields are excluded. The provider's partition is preferred where available; otherwise a time/session-aware split is required.

The official page states that academic research use is granted with required citation and that commercial use requires agreement with the authors. The current implementation does not assume a broader license.

The dataset was not present locally, so no performance claim is made.

Machine-readable inspection output: `output/experiments/public_dataset_compatibility/compatibility_results.json`.
