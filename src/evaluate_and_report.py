#!/usr/bin/env python3
# evaluate_and_report.py (modified: automatic label normalization)
# Usage:
#   source ~/nids-env/bin/activate
#   python src/evaluate_and_report.py --test-csv data/NSL-KDD/KDDTest+_bin_fixed.csv

import argparse
import json
from pathlib import Path
import joblib
import pandas as pd
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score, roc_curve, precision_recall_curve, auc
import matplotlib.pyplot as plt

# ------------ settings (adjust if needed) -------------
BASE = Path.home() / "nids-env" / "NIDS-project"
MODELS = BASE / "models"
REPORT_DIR = BASE / "reports"
REPORT_DIR.mkdir(exist_ok=True, parents=True)
PREPROC_PATH = MODELS / "preprocessor.joblib"
MODEL_PATH = MODELS / "rf_model.joblib"
THRESH_PATH = MODELS / "threshold.txt"
# -----------------------------------------------------

def load_model():
    pre = joblib.load(PREPROC_PATH)
    clf = joblib.load(MODEL_PATH)
    threshold = float(THRESH_PATH.read_text().strip()) if THRESH_PATH.exists() else 0.5
    return pre, clf, threshold

def plot_confusion(y_true, y_pred, class_names, outp):
    cm = confusion_matrix(y_true, y_pred, labels=[0,1])
    fig, ax = plt.subplots(figsize=(6,5))
    im = ax.imshow(cm, interpolation='nearest', aspect='auto', cmap="viridis")
    ax.set_xticks(np.arange(len(class_names)))
    ax.set_yticks(np.arange(len(class_names)))
    ax.set_xticklabels(class_names, rotation=45, ha='right')
    ax.set_yticklabels(class_names)
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            ax.text(j, i, cm[i,j], ha='center', va='center',
                    color='white' if cm[i,j] > cm.max()/2 else 'black', fontsize=12)
    ax.set_ylabel('True')
    ax.set_xlabel('Predicted')
    fig.tight_layout()
    fig.savefig(outp)
    plt.close(fig)

def plot_roc_if_possible(y_true_bin, y_score, outp):
    fig, ax = plt.subplots()
    if len(np.unique(y_true_bin)) == 2:
        fpr, tpr, _ = roc_curve(y_true_bin, y_score)
        roc_auc = auc(fpr, tpr)
        ax.plot(fpr, tpr, label=f'ROC AUC={roc_auc:.3f}')
        ax.plot([0,1],[0,1],'--', color='orange')
        ax.set_xlabel('FPR'); ax.set_ylabel('TPR'); ax.set_title(f'ROC AUC={roc_auc:.3f}')
        ax.legend()
        fig.tight_layout()
        fig.savefig(outp)
        plt.close(fig)
        return roc_auc
    else:
        # cannot compute ROC if only one class present
        ax.text(0.5, 0.5, "ROC not available (single-class in y_true)", ha='center', va='center')
        ax.set_axis_off()
        fig.savefig(outp)
        plt.close(fig)
        return None

def plot_pr_if_possible(y_true_bin, y_score, outp):
    fig, ax = plt.subplots()
    if len(np.unique(y_true_bin)) == 2:
        precision, recall, _ = precision_recall_curve(y_true_bin, y_score)
        pr_auc = auc(recall, precision)
        ax.plot(recall, precision, label=f'PR AUC={pr_auc:.3f}')
        ax.set_xlabel('Recall'); ax.set_ylabel('Precision'); ax.set_title(f'PR AUC={pr_auc:.3f}')
        ax.legend()
        fig.tight_layout()
        fig.savefig(outp)
        plt.close(fig)
        return pr_auc
    else:
        ax.text(0.5, 0.5, "PR curve not available (single-class in y_true)", ha='center', va='center')
        ax.set_axis_off()
        fig.savefig(outp)
        plt.close(fig)
        return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-csv", required=True, help="test CSV (raw features + label column)")
    args = parser.parse_args()

    pre, clf, threshold = load_model()
    test_csv = Path(args.test_csv)
    if not test_csv.exists():
        print("Test CSV not found:", test_csv)
        return

    df = pd.read_csv(test_csv)

    # -----------------------------
    # Robust label normalization:
    # - ensure label column exists
    # - strip/ lower-case / unify to 'normal' or 'attack'
    # -----------------------------
    if "label" not in df.columns:
        print("[ERROR] test csv has no 'label' column. Exiting.")
        return

    # normalize strings: strip, lower, remove trailing dots
    df['label'] = df['label'].astype(str).str.strip().str.lower().str.replace('.', '', regex=False)
    # unify: normal stays normal, everything else => attack
    df['label'] = df['label'].apply(lambda x: 'normal' if x == 'normal' else 'attack')

    # Prepare X and y
    X_raw = df.drop(columns=["label"])
    y_series = df["label"]
    y_bin = (y_series == "attack").astype(int)  # 1 for attack, 0 for normal

    # Transform features using preprocessor (may throw if columns mismatch)
    try:
        Xt = pre.transform(X_raw)
    except Exception as e:
        print("[PreprocError] preprocessor.transform failed:", e)
        print("Check that the CSV columns match the training preprocessor expected columns.")
        return

    proba = clf.predict_proba(Xt)
    classes = list(clf.classes_)
    if 'attack' in classes:
        atk_idx = classes.index('attack')
    else:
        # fallback: if model classes are [0,1] assume index 1 is attack
        atk_idx = 1 if len(classes) > 1 else 0

    scores = proba[:, atk_idx]
    y_pred_bin = (scores >= threshold).astype(int)

    # classification report
    report = classification_report(y_bin, y_pred_bin, target_names=["normal", "attack"], output_dict=True)
    print("Classification report (binary):")
    print(classification_report(y_bin, y_pred_bin, target_names=["normal","attack"]))

    # save report json
    with open(REPORT_DIR / "classification_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    # confusion matrix plot
    plot_confusion(y_bin, y_pred_bin, class_names=["normal", "attack"], outp=REPORT_DIR / "confusion.png")

    # ROC
    rocauc = plot_roc_if_possible(y_bin, scores, outp=REPORT_DIR / "roc.png")

    # PR curve
    pr_auc = plot_pr_if_possible(y_bin, scores, outp=REPORT_DIR / "pr_curve.png")

    # summary
    summary = {
        "threshold": threshold,
        "roc_auc": float(rocauc) if rocauc is not None else None,
        "pr_auc": float(pr_auc) if pr_auc is not None else None,
        "report_summary": report
    }
    with open(REPORT_DIR / "summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("Results written to", REPORT_DIR)

if __name__ == "__main__":
    main()

