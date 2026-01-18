import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    roc_auc_score,
    confusion_matrix,
)


def train_random_forest(X_train, Y_train, seed=42):
    """
    Train a RandomForestClassifier for binary Netflix vs non-Netflix traffic.
    """
    model = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_split=2,
        min_samples_leaf=1,
        class_weight="balanced_subsample",
        random_state=seed,
        n_jobs=-1,
    )
    model.fit(X_train, Y_train)
    return model


def evaluate_binary_classifier(model, X_val, Y_val):
    """
    Evaluate a binary classifier and return a metrics dict.
    """
    y_true = np.asarray(Y_val)
    y_pred = model.predict(X_val)

    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true,
        y_pred,
        average="binary",
        zero_division=0,
    )
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
    }

    if hasattr(model, "predict_proba"):
        y_prob = model.predict_proba(X_val)[:, 1]
        metrics["roc_auc"] = float(roc_auc_score(y_true, y_prob))

    return metrics