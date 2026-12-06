# Evaluation Methodology

## Binary detection

Ground truth is evaluated after prediction generation. Normal/benign is 0 and
attack/malicious is 1. `NONE` is a normal prediction; every other detector
category is a binary attack alert.

The confusion matrix is ordered rows/columns `[normal, attack]`:

```text
[[TN, FP],
 [FN, TP]]
```

Reported metrics are TP, TN, FP, FN, accuracy, precision, recall, F1,
specificity, false-positive rate, balanced accuracy, macro F1, and coverage
counts. Unknown ground truth is excluded from the binary denominator and
reported explicitly.

## Multiclass categories

Multiclass scoring credits only `NONE`, `BRUTE_FORCE`, `WEB_RECON`, and
`DATA_EXFILTRATION` as compatible categories. Generic `ATTACK`, `OTHER_ATTACK`,
unknown labels, and unsupported categories are retained in the confusion matrix
but are not converted into supported categories. Category accuracy, macro F1,
weighted F1, unsupported records, unknown predictions, and category mismatches
are reported separately.

## XGBoost

XGBoost is the only ML model. The target is `label`; it is never a feature.
`scenario`, `event_id`, `episode_id`, `actor_id`, `source_ip`, and
`destination_ip` are excluded from the privacy-aware model. An 80/20
`GroupShuffleSplit` by `episode_id` is generated once per seed and reused for
all privacy levels. The saved configuration records zero episode overlap,
features, categorical representation, unknown categories, and class counts.

Binary ROC-AUC and PR-AUC use attack probability as the positive score. The
confusion matrix and FPR use the same attack-positive convention.

## Limitations

Metrics describe the supplied synthetic/developer-handoff data only. They are
not evidence of real-world generalization. Privacy indicators and k-anonymity
diagnostics are empirical; no differential-privacy guarantee is claimed.
