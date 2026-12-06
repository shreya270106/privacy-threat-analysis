# Model Explainability Report

The project retains XGBoost as its only machine-learning model. Explainability uses XGBoost-native prediction contributions (`pred_contribs=True`), which are TreeSHAP values for the fitted trees. They explain model output contributions; they are not causal explanations.

The same episode-aware split, training-only categorical representation and forbidden-feature policy as the primary 100K benchmark are used. Ground-truth fields and identity fields are excluded from both model training and explanations.

Outputs:

- `output/experiments/repaired_explainability/explainability_results.json`
- `output/experiments/repaired_explainability/global_feature_importance.csv`
- `output/experiments/repaired_explainability/feature_importance_L0.png`
- `output/experiments/repaired_explainability/feature_importance_L1.png`
- `output/experiments/repaired_explainability/feature_importance_L2.png`
- `output/experiments/repaired_explainability/feature_importance_L3.png`

The executed run used 20,096 held-out records per privacy level and zero episode overlap. In the saved run, `result` had the largest mean absolute contribution at L0/L1, while `bytes_out` was largest at L2/L3. This is an empirical model explanation, not evidence that either feature causes attacks.
