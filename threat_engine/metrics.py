"""
Threat Engine evaluation metrics.

Ground-truth labels are used ONLY after prediction,
for evaluating detector performance.
"""

ATTACK_LABEL_MAP = {
    "NONE": "NONE",
    "BRUTE_FORCE": "BRUTE_FORCE",
    "WEB_RECON": "WEB_RECON",
    "DATA_EXFILTRATION": "DATA_EXFILTRATION",

    # Privacy Engine generalized labels
    "AUTH_ATTACK": "BRUTE_FORCE",
    "WEB_ATTACK": "WEB_RECON",
    "DATA_ATTACK": "DATA_EXFILTRATION",
}


def _binary_attack_flag(value):
    """Convert a raw label or canonical record to an evaluation-only flag."""

    if isinstance(value, dict):
        if "label" in value:
            value = value["label"]
        elif "is_attack" in value:
            value = value["is_attack"]
        else:
            value = value.get("attack_type", "NONE")
    if isinstance(value, bool):
        return value
    text = str(value).strip().upper()
    if text in {
        "ATTACK", "TRUE", "1", "YES", "BRUTE_FORCE", "WEB_RECON",
        "DATA_EXFILTRATION", "AUTH_ATTACK", "WEB_ATTACK", "DATA_ATTACK",
    }:
        return True
    if text in {"NORMAL", "BENIGN", "CLEAN", "NONE", "FALSE", "0", "NO"}:
        return False
    return None


def evaluate_binary_predictions(ground_truth, predictions):
    """Evaluate binary attack detection independently of attack categories.

    ``ground_truth`` is evaluation input only.  It may contain raw labels,
    canonical records, or booleans.  Detector predictions are binaryized as
    ``NONE = normal`` and every other prediction = ``attack``.
    """

    if len(ground_truth) != len(predictions):
        raise ValueError("Ground truth and predictions must have the same length.")

    actual = [_binary_attack_flag(value) for value in ground_truth]
    predicted = [str(value).upper() != "NONE" for value in predictions]
    known = [value is not None for value in actual]

    tp = sum(expected is True and observed for expected, observed, include in zip(actual, predicted, known) if include)
    tn = sum(expected is False and not observed for expected, observed, include in zip(actual, predicted, known) if include)
    fp = sum(expected is False and observed for expected, observed, include in zip(actual, predicted, known) if include)
    fn = sum(expected is True and not observed for expected, observed, include in zip(actual, predicted, known) if include)
    total = sum(known)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    specificity = tn / (tn + fp) if tn + fp else 0.0
    false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
    normal_precision = tn / (tn + fn) if tn + fn else 0.0
    normal_recall = specificity
    normal_f1 = 2 * normal_precision * normal_recall / (normal_precision + normal_recall) if normal_precision + normal_recall else 0.0
    macro_f1 = (f1 + normal_f1) / 2

    return {
        "total_records": len(actual),
        "records_evaluated": total,
        "unknown_ground_truth_records": len(actual) - total,
        "attack_records": sum(value is True for value in actual),
        "normal_records": sum(value is False for value in actual),
        "detected_attack_records": sum(observed for observed, include in zip(predicted, known) if include),
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "specificity": specificity,
        "false_positive_rate": false_positive_rate,
        "balanced_accuracy": (recall + specificity) / 2,
        "macro_f1": macro_f1,
        "confusion_matrix": {
            "labels": ["normal", "attack"],
            "rows": [[tn, fp], [fn, tp]],
            "row_definition": "ground_truth",
            "column_definition": "binary_prediction",
        },
    }


def evaluate_predictions(logs, predictions):
    """
    Compare predicted attack types against ground truth.

    Args:
        logs: Protected log records containing ground truth.
        predictions: Detector predictions in the same order.

    Returns:
        Dictionary containing accuracy, precision, recall, F1,
        attack detection rate, and per-class results.
    """

    if len(logs) != len(predictions):
        raise ValueError(
            "Logs and predictions must have the same length."
        )

    # Normalize ground-truth labels so that the generalized
    # labels used by L2/L3 can be compared with the detector's
    # original attack categories.
    ground_truth = [
        ATTACK_LABEL_MAP.get(
            str(log.get("attack_type", "NONE")).upper(),
            str(log.get("attack_type", "NONE")).upper()
        )
        for log in logs
    ]
    attack_flags = []
    for log, actual in zip(logs, ground_truth):
        if "is_attack" in log:
            flag = _binary_attack_flag(log.get("is_attack"))
            attack_flags.append(flag if flag is not None else (actual != "NONE"))
        else:
            attack_flags.append(actual != "NONE")
    normalized_predictions = [str(prediction).upper() for prediction in predictions]
    labels = ["NONE", "BRUTE_FORCE", "WEB_RECON", "DATA_EXFILTRATION"]
    labels.extend(sorted(set(ground_truth + normalized_predictions) - set(labels)))
    confusion = [[0 for _ in labels] for _ in labels]
    label_index = {label: index for index, label in enumerate(labels)}
    for actual, predicted in zip(ground_truth, normalized_predictions):
        confusion[label_index[actual]][label_index[predicted]] += 1

    total = len(logs)

    # Overall accuracy
    correct = sum(
            actual == predicted
        for actual, predicted in zip(
            ground_truth,
            normalized_predictions
        )
    )

    accuracy = correct / total if total else 0.0

    # Attack classes used by the Threat Engine
    attack_classes = [
        "BRUTE_FORCE",
        "WEB_RECON",
        "DATA_EXFILTRATION",
    ]

    per_class = {}

    for attack_type in attack_classes:

        # True positives
        tp = sum(
            actual == attack_type
            and predicted == attack_type
            for actual, predicted in zip(
                ground_truth,
                normalized_predictions
            )
        )

        # False positives
        fp = sum(
            actual != attack_type
            and predicted == attack_type
            for actual, predicted in zip(
                ground_truth,
                normalized_predictions
            )
        )

        # False negatives
        fn = sum(
            actual == attack_type
            and predicted != attack_type
            for actual, predicted in zip(
                ground_truth,
                normalized_predictions
            )
        )

        # Precision
        precision = (
            tp / (tp + fp)
            if (tp + fp)
            else 0.0
        )

        # Recall
        recall = (
            tp / (tp + fn)
            if (tp + fn)
            else 0.0
        )

        # F1 score
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall)
            else 0.0
        )

        per_class[attack_type] = {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    # Total number of actual attack records
    actual_attacks = sum(flag is True for flag in attack_flags)

    # Number of actual attacks detected as any attack
    detected_attacks = sum(
        is_attack is True and predicted != "NONE"
        for is_attack, predicted in zip(attack_flags, normalized_predictions)
    )

    # Overall attack detection rate
    attack_detection_rate = (
        detected_attacks / actual_attacks
        if actual_attacks
        else 0.0
    )

    supported_labels = set(attack_classes)
    supported_detections = sum(
        predicted in supported_labels
        for predicted in normalized_predictions
    )
    false_positive_records = sum(
        actual == "NONE" and predicted != "NONE"
        for actual, predicted in zip(ground_truth, normalized_predictions)
    )
    false_negative_records = sum(
        is_attack is True and predicted == "NONE"
        for is_attack, predicted in zip(attack_flags, normalized_predictions)
    )
    unsupported_attack_records = sum(
        is_attack is True and actual not in supported_labels
        for is_attack, actual in zip(attack_flags, ground_truth)
    )
    attack_category_errors = sum(
        is_attack is True and actual != predicted
        for is_attack, actual, predicted in zip(
            attack_flags, ground_truth, normalized_predictions
        )
    )
    unsupported_attack_predictions = {}
    for actual, predicted, is_attack in zip(
        ground_truth, normalized_predictions, attack_flags
    ):
        if is_attack is True and actual not in supported_labels and predicted != "NONE":
            key = f"{actual}->{predicted}"
            unsupported_attack_predictions[key] = unsupported_attack_predictions.get(key, 0) + 1

    compatible = set(attack_classes) | {"NONE"}
    compatible_rows = [
        (actual, predicted)
        for actual, predicted in zip(ground_truth, normalized_predictions)
        if actual in compatible
    ]
    category_support = {
        attack_type: sum(actual == attack_type for actual, _ in compatible_rows)
        for attack_type in attack_classes
    }
    macro_f1 = sum(values["f1"] for values in per_class.values()) / len(per_class)
    supported_total = sum(category_support.values())
    weighted_f1 = (
        sum(per_class[name]["f1"] * category_support[name] for name in attack_classes) / supported_total
        if supported_total else 0.0
    )
    unknown_predictions = sorted(
        set(normalized_predictions) - supported_labels - {"NONE"}
    )

    return {
        "total_records": total,
        "correct_predictions": correct,
        "accuracy": accuracy,
        "attack_records": actual_attacks,
        "detected_attacks": detected_attacks,
        "attack_detection_rate": attack_detection_rate,
        "supported_detections": supported_detections,
        "false_positive_records": false_positive_records,
        "false_negative_records": false_negative_records,
        "unsupported_attack_records": unsupported_attack_records,
        "attack_category_errors": attack_category_errors,
        "unsupported_attack_predictions": unsupported_attack_predictions,
        "category_evaluated_records": len(compatible_rows),
        "category_unsupported_records": total - len(compatible_rows),
        "category_correct_predictions": sum(actual == predicted for actual, predicted in compatible_rows),
        "category_accuracy": (
            sum(actual == predicted for actual, predicted in compatible_rows) / len(compatible_rows)
            if compatible_rows else 0.0
        ),
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "unknown_predictions": unknown_predictions,
        "per_class": per_class,
        "confusion_matrix": {
            "labels": labels,
            "rows": confusion,
            "row_definition": "ground_truth",
            "column_definition": "prediction",
        },
        "unsupported_ground_truth": {
            label: ground_truth.count(label)
            for label in labels
            if label not in {"NONE", "BRUTE_FORCE", "WEB_RECON", "DATA_EXFILTRATION"}
        },
    }


def print_metrics(metrics):
    """Print evaluation results in a readable format."""

    print("\n=== Threat Detection Results ===")

    print(
        f"Total records: "
        f"{metrics['total_records']}"
    )

    print(
        f"Correct predictions: "
        f"{metrics['correct_predictions']}"
    )

    print(
        f"Accuracy: "
        f"{metrics['accuracy']:.4f}"
    )

    print(
        f"Attack records: "
        f"{metrics['attack_records']}"
    )

    print(
        f"Detected attacks: "
        f"{metrics['detected_attacks']}"
    )

    print(
        f"Attack Detection Rate: "
        f"{metrics['attack_detection_rate']:.4f}"
    )

    print("\n--- Per Attack Type ---")

    for attack_type, values in metrics["per_class"].items():

        print(f"\n{attack_type}")

        print(
            f"  Precision: "
            f"{values['precision']:.4f}"
        )

        print(
            f"  Recall:    "
            f"{values['recall']:.4f}"
        )

        print(
            f"  F1:        "
            f"{values['f1']:.4f}"
        )

        print(
            f"  TP:        "
            f"{values['true_positive']}"
        )

        print(
            f"  FP:        "
            f"{values['false_positive']}"
        )

        print(
            f"  FN:        "
            f"{values['false_negative']}"
        )
