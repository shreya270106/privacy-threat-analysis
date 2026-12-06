"""Leakage-aware XGBoost evaluation. XGBoost is intentionally the only model here."""
import json
from pathlib import Path
import pandas as pd
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix, roc_auc_score, average_precision_score, balanced_accuracy_score
from sklearn.model_selection import GroupShuffleSplit
from privacy_engine.transformations import PrivacyTransformer


EXCLUDED = {"scenario", "event_id", "episode_id", "label"}
IDENTITY_FIELDS = {"actor_id", "source_ip", "destination_ip"}
GROUND_TRUTH_FIELDS = {
    "label", "is_attack", "attack_type", "attack_label", "ground_truth",
    "target", "malicious", "scenario", "label_state",
}
IDENTIFIER_FIELDS = {
    "event_id", "episode_id", "actor_id", "source_ip", "destination_ip",
}
FORBIDDEN_FEATURES = GROUND_TRUTH_FIELDS | IDENTIFIER_FIELDS
DEFAULT_EXCLUDED = EXCLUDED | IDENTITY_FIELDS | GROUND_TRUTH_FIELDS
# Public semantic buckets used for cross-level representation. These are
# deterministic and are never learned from test rows or labels.
SHARED_ACTION_VOCABULARY = [
    "AUTHENTICATION", "FILE_ACCESS", "NETWORK_CONNECTION",
    "SENSITIVE_RESOURCE_ACCESS", "SYSTEM_COMMAND", "WEB_ACCESS",
    "PRIVILEGED_ACCESS", "UNKNOWN_ACTION", "OTHER_ACTION",
]


def load_jsonl(path):
    with Path(path).open(encoding="utf-8") as handle:
        return pd.DataFrame(json.loads(line) for line in handle if line.strip())


def _features(frame, excluded=None, fit_schema=None, shared_representation=False):
    excluded = {str(column).strip().lower() for column in (excluded or EXCLUDED)}
    drop_columns = [column for column in frame.columns if str(column).strip().lower() in excluded]
    data = frame.drop(columns=drop_columns, errors="ignore").copy()
    # Identity fields are retained only as hashed categorical values, never as target labels.
    for col in data.columns:
        if pd.api.types.is_object_dtype(data[col]) or pd.api.types.is_string_dtype(data[col]):
            if col == "timestamp":
                data[col] = pd.to_datetime(data[col], errors="coerce", utc=True).astype("int64") / 10**9
            elif shared_representation and col == "action":
                transformer = PrivacyTransformer("shared-public-mapping")
                data[col] = data[col].map(transformer.categorize_action).fillna("OTHER_ACTION")
            else:
                data[col] = data[col].astype(str)
    categorical = [c for c in data.columns if pd.api.types.is_object_dtype(data[c]) or pd.api.types.is_string_dtype(data[c])]
    if fit_schema is None:
        fit_schema = {}
        for col in categorical:
            values = sorted(data[col].astype(str).dropna().unique())
            fit_schema[col] = values
    for col in categorical:
        allowed = fit_schema.get(col, [])
        data[col] = pd.Categorical(data[col].astype(str), categories=allowed).codes
    return data.apply(pd.to_numeric, errors="coerce").fillna(0), fit_schema


def validate_feature_policy(frame, excluded_features=None, role="dataset"):
    """Reject forbidden fields that were not explicitly excluded."""
    columns = {str(column).strip().lower() for column in frame.columns}
    excluded = {str(column).strip().lower() for column in (excluded_features or DEFAULT_EXCLUDED)}
    unsafe = sorted((columns & FORBIDDEN_FEATURES) - excluded)
    if unsafe:
        raise ValueError(
            f"Forbidden model features in {role}: {unsafe}. "
            "Pass an exclusion policy that explicitly excludes every forbidden field."
        )
    return excluded


def validate_feature_schema(train_frame, test_frame, excluded_features=None):
    """Require identical raw train/test feature columns after exclusions."""
    excluded = {str(column).strip().lower() for column in (excluded_features or DEFAULT_EXCLUDED)}
    train_columns = {str(column).strip().lower() for column in train_frame.columns} - excluded
    test_columns = {str(column).strip().lower() for column in test_frame.columns} - excluded
    if train_columns != test_columns:
        raise ValueError(
            "Training and prediction feature schemas differ: "
            f"missing_from_test={sorted(train_columns - test_columns)}, "
            f"unexpected_in_test={sorted(test_columns - train_columns)}"
        )


def evaluate_xgboost(frame, train_frame=None, test_frame=None, seed=42, test_size=0.2, excluded_features=None, shared_representation=False):
    try:
        from xgboost import XGBClassifier
    except ImportError as exc:
        raise RuntimeError("XGBoost is required for ML evaluation; install requirements.txt") from exc
    if "label" not in frame or "episode_id" not in frame:
        raise ValueError("Dataset must contain label and episode_id for leakage-safe evaluation")
    train = frame if train_frame is None else train_frame
    if test_frame is None:
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        train_idx, test_idx = next(splitter.split(frame, frame["label"], groups=frame["episode_id"]))
        fit = train if train_frame is not None else frame.iloc[train_idx]
        test = frame.iloc[test_idx]
    else:
        fit, test = train, test_frame
    excluded = set(excluded_features or DEFAULT_EXCLUDED)
    validate_feature_policy(frame, excluded, role="full dataset")
    validate_feature_policy(fit, excluded, role="training data")
    validate_feature_policy(test, excluded, role="test data")
    validate_feature_schema(fit, test, excluded)
    labels = sorted(set(fit["label"].astype(str)) | set(test["label"].astype(str)))
    label_to_int = {label: i for i, label in enumerate(labels)}
    x_train, schema = _features(fit.drop(columns=["label"]), excluded=excluded, shared_representation=shared_representation)
    if shared_representation and "action" in schema:
        schema["action"] = list(SHARED_ACTION_VOCABULARY)
        x_train, schema = _features(fit.drop(columns=["label"]), excluded=excluded, fit_schema=schema, shared_representation=True)
    x_test, _ = _features(test.drop(columns=["label"]), excluded=excluded, fit_schema=schema, shared_representation=shared_representation)
    x_test = x_test.reindex(columns=x_train.columns, fill_value=0)
    y_train = fit["label"].astype(str).map(label_to_int)
    y_test = test["label"].astype(str).map(label_to_int)
    model = XGBClassifier(n_estimators=120, max_depth=5, learning_rate=0.08, subsample=0.9, colsample_bytree=0.9, objective="multi:softprob" if len(labels) > 2 else "binary:logistic", eval_metric="mlogloss" if len(labels) > 2 else "logloss", random_state=seed, n_jobs=2)
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    precision, recall, f1, _ = precision_recall_fscore_support(y_test, pred, average="weighted", zero_division=0)
    matrix = confusion_matrix(y_test, pred, labels=list(range(len(labels))))
    fpr = None
    roc_auc = None
    pr_auc = None
    if len(labels) == 2:
        # ``labels`` and the confusion matrix are ordered explicitly.  The
        # attack class, not the second column by position, is the positive
        # class for threat-detection metrics.
        attack_index = label_to_int.get("attack", 0)
        normal_index = label_to_int.get("normal", 1)
        true_attack, missed_attack = matrix[attack_index]
        false_attack, true_normal = matrix[normal_index]
        fpr = false_attack / (false_attack + true_normal) if (false_attack + true_normal) else None
        probabilities = model.predict_proba(x_test)[:, attack_index]
        attack_truth = (y_test == attack_index).astype(int)
        roc_auc = roc_auc_score(attack_truth, probabilities)
        pr_auc = average_precision_score(attack_truth, probabilities)
    importance = sorted(({"feature": name, "importance": float(value)} for name, value in zip(x_train.columns, model.feature_importances_)), key=lambda item: item["importance"], reverse=True)[:25]
    unknown_categories = {}
    for col, allowed in schema.items():
        if col in test.columns:
            values = test[col].astype(str)
            if shared_representation and col == "action":
                transformer = PrivacyTransformer("shared-public-mapping")
                values = values.map(transformer.categorize_action).fillna("OTHER_ACTION")
            unknown_categories[col] = int((~values.isin(allowed)).sum())
    class_precision, class_recall, class_f1, class_support = precision_recall_fscore_support(y_test, pred, labels=list(range(len(labels))), zero_division=0)
    result = {
        "model": "XGBoost",
        "records": len(test),
        "accuracy": accuracy_score(y_test, pred),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "macro_f1": precision_recall_fscore_support(y_test, pred, average="macro", zero_division=0)[2],
        "weighted_f1": precision_recall_fscore_support(y_test, pred, average="weighted", zero_division=0)[2],
        "balanced_accuracy": balanced_accuracy_score(y_test, pred),
        "false_positive_rate": fpr,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "confusion_matrix": matrix.tolist(),
        "classes": labels,
        "per_class": [{"class": label, "precision": float(class_precision[index]), "recall": float(class_recall[index]), "f1": float(class_f1[index]), "support": int(class_support[index])} for index, label in enumerate(labels)],
        "class_distribution": {"train": {label: int((fit["label"].astype(str) == label).sum()) for label in labels}, "test": {label: int((test["label"].astype(str) == label).sum()) for label in labels}},
        "split": "GroupShuffleSplit by episode_id" if test_frame is None else "explicit episode-aware train/test frames",
        "excluded_features": sorted(excluded),
        "features": list(x_train.columns),
        "feature_importance": importance,
        "representation": "shared_semantic_action_vocabulary" if shared_representation else "training_only_categorical_schema",
        "unknown_categories": unknown_categories,
    }
    return model, result


def privacy_levels(frame, secret_key="sih-validation-key"):
    """Create ML-safe views while retaining labels and episode IDs for evaluation only."""
    base = frame.copy()
    transformer = PrivacyTransformer(secret_key)
    levels = {"L0": base.copy(), "L1": base.copy(), "L2": base.copy(), "L3": base.copy()}
    for level in ["L1", "L2", "L3"]:
        current = levels[level]
        actor_fn = transformer.pseudonymize_actor if level == "L1" else (transformer.mask_actor if level == "L2" else transformer.generalize_actor)
        ip_fn = transformer.pseudonymize_ip if level == "L1" else (transformer.mask_ip if level == "L2" else transformer.generalize_ip)
        for field in ("actor_id",):
            if field in current:
                current[field] = current[field].map(actor_fn)
        for field in ("source_ip", "destination_ip"):
            if field in current:
                current[field] = current[field].map(ip_fn)
        if level in {"L2", "L3"} and "timestamp" in current:
            current["timestamp"] = current["timestamp"].map(lambda value: transformer.generalize_timestamp(value, 2 if level == "L2" else 3))
        if level == "L2" and "action" in current:
            current["action"] = current["action"].map(transformer.categorize_action)
        if level == "L3" and "action" in current:
            current["action"] = current["action"].map(transformer.categorize_action)
    return levels


def majority_baseline(frame, test_indices):
    train_labels = frame.iloc[[i for i in range(len(frame)) if i not in set(test_indices)]]["label"].astype(str)
    test_labels = frame.iloc[test_indices]["label"].astype(str)
    majority = train_labels.mode().iloc[0]
    pred = [majority] * len(test_labels)
    precision, recall, f1, _ = precision_recall_fscore_support(test_labels, pred, average="weighted", zero_division=0)
    return {"model": "majority_baseline", "majority_class": majority, "records": len(test_labels), "accuracy": accuracy_score(test_labels, pred), "precision": precision, "recall": recall, "f1": f1, "confusion_matrix": confusion_matrix(test_labels, pred).tolist()}


def explain_xgboost_model(
    model,
    train_frame,
    test_frame,
    excluded_features=None,
    shared_representation=False,
    max_local_records=25,
):
    """Return XGBoost-native TreeSHAP explanations for a fitted model.

    XGBoost's prediction contributions are TreeSHAP values. They explain the
    model output for the supplied feature matrix; they are not causal effects.
    The feature matrix is rebuilt using training-only categorical vocabularies.
    """
    excluded = set(excluded_features or DEFAULT_EXCLUDED)
    validate_feature_policy(train_frame, excluded, role="explanation training data")
    validate_feature_policy(test_frame, excluded, role="explanation test data")
    validate_feature_schema(train_frame, test_frame, excluded)
    x_train, schema = _features(
        train_frame.drop(columns=["label"], errors="ignore"),
        excluded=excluded,
        shared_representation=shared_representation,
    )
    if shared_representation and "action" in schema:
        schema["action"] = list(SHARED_ACTION_VOCABULARY)
        x_train, schema = _features(
            train_frame.drop(columns=["label"], errors="ignore"),
            excluded=excluded,
            fit_schema=schema,
            shared_representation=True,
        )
    x_test, _ = _features(
        test_frame.drop(columns=["label"], errors="ignore"),
        excluded=excluded,
        fit_schema=schema,
        shared_representation=shared_representation,
    )
    x_test = x_test.reindex(columns=x_train.columns, fill_value=0)
    try:
        contributions = model.predict(x_test, pred_contribs=True)
    except TypeError:
        import xgboost as xgb
        contributions = model.get_booster().predict(xgb.DMatrix(x_test), pred_contribs=True)
    if getattr(contributions, "ndim", 1) == 3:
        # For multiclass models, retain the contribution vector for the first
        # class and document that the full tensor is available to callers.
        contribution_matrix = contributions[:, 0, :]
    else:
        contribution_matrix = contributions
    feature_names = list(x_train.columns)
    values = contribution_matrix[:, :len(feature_names)]
    global_importance = sorted(
        (
            {"feature": feature, "mean_abs_contribution": float(abs(values[:, index]).mean())}
            for index, feature in enumerate(feature_names)
        ),
        key=lambda item: item["mean_abs_contribution"],
        reverse=True,
    )
    local = []
    for row_index in range(min(max_local_records, len(values))):
        row_values = sorted(
            (
                {"feature": feature, "contribution": float(values[row_index, index])}
                for index, feature in enumerate(feature_names)
            ),
            key=lambda item: abs(item["contribution"]),
            reverse=True,
        )
        local.append({"test_row_index": row_index, "contributions": row_values})
    return {
        "method": "XGBoost TreeSHAP prediction contributions",
        "causal_interpretation": False,
        "features": feature_names,
        "global_importance": global_importance,
        "local_explanations": local,
        "records_explained": len(values),
        "local_records_saved": len(local),
        "bias_contribution_available": bool(contribution_matrix.shape[1] > len(feature_names)),
        "representation": "shared_semantic_action_vocabulary" if shared_representation else "training_only_categorical_schema",
    }
