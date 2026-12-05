"""Leakage-aware XGBoost evaluation. XGBoost is intentionally the only model here."""
import json
from pathlib import Path
import pandas as pd
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix, roc_auc_score, average_precision_score
from sklearn.model_selection import GroupShuffleSplit
from privacy_engine.transformations import PrivacyTransformer


EXCLUDED = {"scenario", "event_id", "episode_id", "label"}
IDENTITY_FIELDS = {"actor_id", "source_ip", "destination_ip"}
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
    excluded = set(excluded or EXCLUDED)
    data = frame.drop(columns=[c for c in excluded if c in frame], errors="ignore").copy()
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
    labels = sorted(set(fit["label"].astype(str)) | set(test["label"].astype(str)))
    label_to_int = {label: i for i, label in enumerate(labels)}
    excluded = set(excluded_features or EXCLUDED)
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
        tn, fp, fn, tp = matrix.ravel()
        fpr = fp / (fp + tn) if (fp + tn) else None
        probabilities = model.predict_proba(x_test)[:, 1]
        roc_auc = roc_auc_score(y_test, probabilities)
        pr_auc = average_precision_score(y_test, probabilities)
    importance = sorted(({"feature": name, "importance": float(value)} for name, value in zip(x_train.columns, model.feature_importances_)), key=lambda item: item["importance"], reverse=True)[:25]
    unknown_categories = {}
    for col, allowed in schema.items():
        if col in test.columns:
            values = test[col].astype(str)
            if shared_representation and col == "action":
                transformer = PrivacyTransformer("shared-public-mapping")
                values = values.map(transformer.categorize_action).fillna("OTHER_ACTION")
            unknown_categories[col] = int((~values.isin(allowed)).sum())
    result = {"model": "XGBoost", "records": len(test), "accuracy": accuracy_score(y_test, pred), "precision": precision, "recall": recall, "f1": f1, "false_positive_rate": fpr, "roc_auc": roc_auc, "pr_auc": pr_auc, "confusion_matrix": matrix.tolist(), "classes": labels, "split": "GroupShuffleSplit by episode_id" if test_frame is None else "explicit episode-aware train/test frames", "excluded_features": sorted(excluded), "features": list(x_train.columns), "feature_importance": importance, "representation": "shared_semantic_action_vocabulary" if shared_representation else "training_only_categorical_schema", "unknown_categories": unknown_categories}
    return model, result


def privacy_levels(frame, secret_key="sih-validation-key"):
    """Create ML-safe views while retaining labels and episode IDs for evaluation only."""
    base = frame.copy()
    transformer = PrivacyTransformer(secret_key)
    levels = {"L0": base.copy(), "L1": base.copy(), "L2": base.copy(), "L3": base.copy()}
    for level in ["L1", "L2", "L3"]:
        current = levels[level]
        current["actor_id"] = current["actor_id"].map(transformer.pseudonymize_actor if level == "L1" else (transformer.mask_actor if level == "L2" else transformer.generalize_actor))
        current["source_ip"] = current["source_ip"].map(transformer.pseudonymize_ip if level == "L1" else (transformer.mask_ip if level == "L2" else transformer.generalize_ip))
        current["destination_ip"] = current["destination_ip"].map(transformer.pseudonymize_ip if level == "L1" else (transformer.mask_ip if level == "L2" else transformer.generalize_ip))
        if level in {"L2", "L3"}:
            current["timestamp"] = current["timestamp"].map(lambda value: transformer.generalize_timestamp(value, 2 if level == "L2" else 3))
        if level == "L2":
            current["action"] = current["action"].map(transformer.categorize_action)
        if level == "L3":
            current["action"] = current["action"].map(transformer.categorize_action)
    return levels


def majority_baseline(frame, test_indices):
    train_labels = frame.iloc[[i for i in range(len(frame)) if i not in set(test_indices)]]["label"].astype(str)
    test_labels = frame.iloc[test_indices]["label"].astype(str)
    majority = train_labels.mode().iloc[0]
    pred = [majority] * len(test_labels)
    precision, recall, f1, _ = precision_recall_fscore_support(test_labels, pred, average="weighted", zero_division=0)
    return {"model": "majority_baseline", "majority_class": majority, "records": len(test_labels), "accuracy": accuracy_score(test_labels, pred), "precision": precision, "recall": recall, "f1": f1, "confusion_matrix": confusion_matrix(test_labels, pred).tolist()}
