# ~/nids-env/NIDS-project/src/prepare_nsl_kdd.py
import pandas as pd
from pathlib import Path
from datetime import datetime

BASE = Path.home() / "nids-env" / "NIDS-project"
DATA = BASE / "data" / "NSL-KDD"
OUT  = DATA
LOGS = BASE / "logs"
LOGS.mkdir(parents=True, exist_ok=True)

REPORT_PATH = LOGS / "quality_report.txt"

COLUMNS = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land","wrong_fragment","urgent",
    "hot","num_failed_logins","logged_in","num_compromised","root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
    "same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
]

def load_txt(path: Path) -> pd.DataFrame:
    # NSL-KDD: comma-separated text with no header
    return pd.read_csv(path, header=None, names=COLUMNS)

def clean_df(df: pd.DataFrame) -> pd.DataFrame:
    # 문자열 공백 제거
    for c in df.select_dtypes(include="object").columns:
        df[c] = df[c].astype(str).str.strip()
    return df

def add_binary_label(df: pd.DataFrame) -> pd.DataFrame:
    # 3-4: 정상/공격 이진 라벨 파생
    # normal → normal, 그 외 모든 공격 레이블 → attack
    df = df.copy()
    df["label_bin"] = df["label"].apply(lambda s: "normal" if s == "normal" else "attack")
    return df

def quick_quality_checks(df: pd.DataFrame, name: str) -> str:
    """
    3-5: 데이터 품질 체크 요약 문자열을 반환.
    - 총 행/열
    - 결측치 수
    - 주요 범주형 컬럼 cardinality 및 예시 값
    - difficulty 컬럼 존재/유니크 값 개수
    - 중복 행 개수
    """
    lines = []
    lines.append(f"== [{name}] Quality Report ==")
    lines.append(f"shape: {df.shape}")
    na_total = int(df.isna().sum().sum())
    lines.append(f"total NA (should be 0 ideally): {na_total}")

    # 타입 간단 요약
    dtype_counts = df.dtypes.value_counts()
    lines.append("dtypes summary:")
    for dt, cnt in dtype_counts.items():
        lines.append(f"  - {dt}: {cnt}")

    # 주요 범주형 컬럼
    for c in ["protocol_type", "service", "flag", "label"]:
        if c in df.columns:
            uniq = df[c].nunique()
            ex = ", ".join(map(str, df[c].unique()[:10]))
            lines.append(f"{c}: nunique={uniq}, examples=[{ex}]")

    # difficulty
    if "difficulty" in df.columns:
        lines.append(f"difficulty nunique: {df['difficulty'].nunique()}")

    # 중복
    dup = int(df.duplicated().sum())
    lines.append(f"duplicate rows: {dup}")

    return "\n".join(lines)

def write_report(text: str):
    with open(REPORT_PATH, "a", encoding="utf-8") as f:
        f.write(f"\n[{datetime.now().isoformat(timespec='seconds')}]\n")
        f.write(text)
        f.write("\n")

def main():
    train_txt = DATA / "KDDTrain+.txt"
    test_txt  = DATA / "KDDTest+.txt"

    # 1) 로드 + 클린
    df_tr = clean_df(load_txt(train_txt))
    df_te = clean_df(load_txt(test_txt))

    # 2) 콘솔 기본 정보
    print("Train shape:", df_tr.shape)
    print("Test  shape:", df_te.shape)
    print("\nTrain label top counts:\n", df_tr["label"].value_counts().head(10))
    print("\nTest  label top counts:\n", df_te["label"].value_counts().head(10))

    # 3) 헤더 포함 CSV 저장(원본 형태)
    out_tr = OUT / "KDDTrain+.csv"
    out_te = OUT / "KDDTest+.csv"
    df_tr.to_csv(out_tr, index=False)
    df_te.to_csv(out_te, index=False)
    print("\nSaved CSV with header:\n ", out_tr, "\n ", out_te)

    # 4) 3-4: 이진 라벨 파생본 추가 저장
    df_tr_bin = add_binary_label(df_tr)
    df_te_bin = add_binary_label(df_te)
    out_tr_bin = OUT / "KDDTrain+_bin.csv"
    out_te_bin = OUT / "KDDTest+_bin.csv"
    df_tr_bin.to_csv(out_tr_bin, index=False)
    df_te_bin.to_csv(out_te_bin, index=False)
    print("Saved BIN CSV:\n ", out_tr_bin, "\n ", out_te_bin)

    # 5) 3-5: 품질 리포트 생성(콘솔 + 파일)
    rep_tr = quick_quality_checks(df_tr, "Train (orig)")
    rep_te = quick_quality_checks(df_te, "Test  (orig)")
    rep_trb = quick_quality_checks(df_tr_bin, "Train (bin)")
    rep_teb = quick_quality_checks(df_te_bin, "Test  (bin)")

    print("\n" + rep_tr)
    print("\n" + rep_te)
    print("\n" + rep_trb)
    print("\n" + rep_teb)

    write_report(rep_tr)
    write_report(rep_te)
    write_report(rep_trb)
    write_report(rep_teb)
    print(f"\nQuality report appended to: {REPORT_PATH}")

if __name__ == "__main__":
    main()

