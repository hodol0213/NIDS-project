# ~/nids-env/NIDS-project/src/train_nsl_kdd_rf.py
import argparse
from pathlib import Path
import joblib
import pandas as pd
import numpy as np

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, precision_recall_curve

# (선택) SMOTE: 소수 클래스 보정
try:
    from imblearn.over_sampling import SMOTE
    HAS_SMOTE = True
except Exception:
    HAS_SMOTE = False


# --------------------------
# 고정 경로
# --------------------------
BASE = Path.home() / "nids-env" / "NIDS-project"
DATA_DIR = BASE / "data" / "NSL-KDD"
MODEL_DIR = BASE / "models"
REPORT_DIR = BASE / "reports"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def load_dataset(binary: bool = True):
    """
    NSL-KDD 데이터 로드.
    binary=True  -> KDDTrain+_bin.csv / KDDTest+_bin.csv  (타겟: label_bin)
    binary=False -> KDDTrain+.csv     / KDDTest+.csv      (타겟: label)
    항상 feature에서 'label' 과 'difficulty' 는 제외.
    """
    if binary:
        train_path = DATA_DIR / "KDDTrain+_bin.csv"
        test_path  = DATA_DIR / "KDDTest+_bin.csv"
        target_col = "label_bin"
    else:
        train_path = DATA_DIR / "KDDTrain+.csv"
        test_path  = DATA_DIR / "KDDTest+.csv"
        target_col = "label"

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            f"데이터 파일이 없습니다.\n"
            f"  {train_path}\n  {test_path}\n"
            f"3단계의 prepare_nsl_kdd.py를 먼저 실행해 CSV를 만들어 주세요."
        )

    df_tr = pd.read_csv(train_path)
    df_te = pd.read_csv(test_path)

    # feature에서 제외할 열 정리
    drop_cols = ["difficulty"]
    # binary 모드면 'label' 도 제외 (원라벨이 남아있기 때문)
    if target_col != "label" and "label" in df_tr.columns:
        drop_cols.append("label")

    # 실제로 존재하는 열만 드롭
    drop_cols = [c for c in drop_cols if c in df_tr.columns]

    # 입력/타겟 분리
    X_tr = df_tr.drop(columns=[target_col] + drop_cols, errors="ignore")
    y_tr = df_tr[target_col].astype(str)

    X_te = df_te.drop(columns=[target_col] + drop_cols, errors="ignore")
    y_te = df_te[target_col].astype(str)

    return (X_tr, y_tr, X_te, y_te, target_col)


def build_preprocessor(X: pd.DataFrame) -> ColumnTransformer:
    """
    범주형/수치형 자동 분리 → 전처리 파이프라인 구성
    - 수치형: StandardScaler
    - 범주형: OneHotEncoder(handle_unknown='ignore')
    """
    cat_cols = X.select_dtypes(include=['object']).columns.tolist()
    num_cols = [c for c in X.columns if c not in cat_cols]

    preproc = ColumnTransformer(
        transformers=[
            ("num", StandardScaler(), num_cols),
            ("cat", OneHotEncoder(handle_unknown="ignore"), cat_cols),
        ],
        remainder="drop",
        sparse_threshold=0.3,  # 가능하면 희소 유지
    )
    return preproc


def apply_smote_if_needed(X_array, y_series, use_smote: bool):
    """
    SMOTE 적용(선택). 희소행렬이면 dense로 변환 후 처리.
    데이터가 크면 메모리 사용량↑ → 기본 False 권장.
    """
    if not use_smote:
        return X_array, y_series

    if not HAS_SMOTE:
        print("[WARN] imbalanced-learn 미설치: SMOTE 사용 불가 (pip install imbalanced-learn)")
        return X_array, y_series

    if hasattr(X_array, "toarray"):  # sparse -> dense
        X_in = X_array.toarray()
    else:
        X_in = X_array

    print("[INFO] SMOTE 적용 중... (메모리 사용량↑)")
    sm = SMOTE(random_state=42)
    X_res, y_res = sm.fit_resample(X_in, y_series)
    return X_res, y_res


def save_feature_names(preproc: ColumnTransformer, out_path: Path):
    """
    전처리 이후의 최종 feature 이름 저장
    - 실시간 단계에서 피처 매핑에 유용
    """
    names = []
    # 숫자 컬럼
    num_cols = preproc.transformers_[0][2] if preproc.transformers_ else []
    names.extend(list(num_cols))

    # 범주형 원-핫 컬럼
    ohe = preproc.named_transformers_.get("cat")
    cat_cols = preproc.transformers_[1][2] if ohe is not None else []
    if ohe is not None and hasattr(ohe, "get_feature_names_out"):
        names.extend(ohe.get_feature_names_out(cat_cols).tolist())
    else:
        names.extend([f"ohe_{i}" for i in range(getattr(ohe, "n_features_in_", 0))])

    out_path.write_text("\n".join(map(str, names)), encoding="utf-8")


def save_class_labels(clf: RandomForestClassifier, out_path: Path):
    """
    클래스 순서를 파일로 저장 (예: ['attack','normal'] 등)
    - 이진 모드에서 'attack'의 인덱스를 찾을 때 사용
    """
    out_path.write_text("\n".join(map(str, clf.classes_)), encoding="utf-8")


def suggest_threshold_binary(clf, preproc, X_te: pd.DataFrame, y_te: pd.Series, out_path: Path):
    """
    이진 분류 전용: 테스트셋에서 PR 곡선을 기준으로 F1이 최대가 되는 threshold를 제안.
    - 결과를 파일로 저장 (models/threshold.txt)
    """
    # y_true: 1=attack, 0=normal 가정
    y_true = (y_te.astype(str) == "attack").astype(int).values
    proba = clf.predict_proba(preproc.transform(X_te))
    classes = list(clf.classes_)
    if "attack" in classes:
        pos_idx = classes.index("attack")
    else:
        pos_idx = 1 if len(classes) > 1 else 0
    y_score = proba[:, pos_idx]

    prec, rec, thr = precision_recall_curve(y_true, y_score)
    f1 = 2 * prec[:-1] * rec[:-1] / (prec[:-1] + rec[:-1] + 1e-12)
    best_thr = float(thr[np.argmax(f1)]) if len(thr) else 0.5
    out_path.write_text(str(best_thr), encoding="utf-8")
    return best_thr


def main():
    parser = argparse.ArgumentParser(description="Train RandomForest on NSL-KDD")
    parser.add_argument("--multiclass", action="store_true",
                        help="다중 분류로 학습 (기본은 이진 분류: normal vs attack)")
    parser.add_argument("--use-smote", action="store_true",
                        help="SMOTE로 클래스 불균형 보정 (데이터가 크면 메모리↑)")
    parser.add_argument("--n-estimators", type=int, default=200,
                        help="RandomForest 트리 개수 (기본 200)")
    args = parser.parse_args()

    binary = not args.multiclass
    X_tr, y_tr, X_te, y_te, target_col = load_dataset(binary=binary)
    print(f"[INFO] Loaded dataset. Train={X_tr.shape}, Test={X_te.shape}, target={target_col}")

    # 전처리
    preproc = build_preprocessor(X_tr)
    print("[INFO] Fitting preprocessor...")
    X_tr_proc = preproc.fit_transform(X_tr)
    X_te_proc = preproc.transform(X_te)

    # (선택) SMOTE
    X_tr_fit, y_tr_fit = apply_smote_if_needed(X_tr_proc, y_tr, use_smote=args.use_smote)

    # 모델 학습
    clf = RandomForestClassifier(
        n_estimators=args.n_estimators,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )
    print("[INFO] Training RandomForest...")
    clf.fit(X_tr_fit, y_tr_fit)

    # 평가 (Train)
    print("\n[RESULT] Train set performance")
    y_tr_pred = clf.predict(X_tr_fit if args.use_smote else X_tr_proc)
    print(classification_report(y_tr_fit if args.use_smote else y_tr, y_tr_pred))

    # 평가 (Test)
    print("\n[RESULT] Test set performance")
    y_te_pred = clf.predict(X_te_proc)
    print(classification_report(y_te, y_te_pred))

    # 혼동행렬
    cm_tr = confusion_matrix(y_tr_fit if args.use_smote else y_tr, y_tr_pred)
    cm_te = confusion_matrix(y_te, y_te_pred)

    # ===== 저장물 =====
    preproc_path   = MODEL_DIR / "preprocessor.joblib"
    model_path     = MODEL_DIR / "rf_model.joblib"
    featnames_path = MODEL_DIR / "feature_names.txt"
    classlbl_path  = MODEL_DIR / "class_labels.txt"
    report_path    = REPORT_DIR / ("report_multiclass.txt" if args.multiclass else "report_binary.txt")

    joblib.dump(preproc, preproc_path)
    joblib.dump(clf, model_path)
    save_feature_names(preproc, featnames_path)
    save_class_labels(clf, classlbl_path)

    # (이진 전용) 권장 임계치 저장
    if binary:
        thr_path = MODEL_DIR / "threshold.txt"
        best_thr = suggest_threshold_binary(clf, preproc, X_te, y_te, thr_path)
        print(f"[INFO] Suggested threshold (by max F1 on test): {best_thr:.4f} -> saved to {thr_path}")

    # 리포트 저장
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(f"# NSL-KDD RandomForest Report\n")
        f.write(f"- Mode: {'Multiclass' if args.multiclass else 'Binary (normal vs attack)'}\n")
        f.write(f"- n_estimators: {args.n_estimators}\n")
        f.write(f"- Use SMOTE: {args.use_smote}\n")
        f.write(f"- Train shape: {X_tr.shape}, Test shape: {X_te.shape}\n\n")

        f.write("## Train Classification Report\n")
        f.write(classification_report(y_tr_fit if args.use_smote else y_tr, y_tr_pred))
        f.write("\n## Train Confusion Matrix\n")
        f.write(np.array2string(cm_tr))

        f.write("\n\n## Test Classification Report\n")
        f.write(classification_report(y_te, y_te_pred))
        f.write("\n## Test Confusion Matrix\n")
        f.write(np.array2string(cm_te))
        f.write("\n")

    print(f"\n[INFO] Saved files:")
    print(f"  - Preprocessor : {preproc_path}")
    print(f"  - Model        : {model_path}")
    print(f"  - Feature names: {featnames_path}")
    print(f"  - Class labels : {classlbl_path}")
    if binary:
        print(f"  - Threshold    : {MODEL_DIR / 'threshold.txt'}")
    print(f"  - Report       : {report_path}")


if __name__ == "__main__":
    main()

