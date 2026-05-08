# ~/nids-env/NIDS-project/src/realtime_nids_rf.py
import json
import time
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP

from feature_extractor import (
    FlowTable, proto_to_text, canonical_5tuple,
)

# ========== 간단 설정 ==========
BASE   = Path.home() / "nids-env" / "NIDS-project"
MODELS = BASE / "models"
LOGDIR = BASE / "logs"
LOGDIR.mkdir(parents=True, exist_ok=True)

PREPROC_PATH = MODELS / "preprocessor.joblib"
MODEL_PATH   = MODELS / "rf_model.joblib"
THRESH_PATH  = MODELS / "threshold.txt"   # 없으면 0.5 사용

# 캡처할 인터페이스 이름 (예: ens33 / enp0s8 / vboxnet0)
IFACE       = "ens33"
WINDOW_SEC  = 5.0
PRINT_ALERT = True

# 소음 줄이기 옵션
EXCLUDE_DNS          = True    # DNS(53) 제외
EXCLUDE_MULTICAST    = True    # 224.0.0.0/4 멀티캐스트 제외(mDNS/SSDP 등)
EXCLUDE_IP_FRAGMENTS = True    # IP 분절(테어드롭류) 제외

# 콘솔 알람 중복 억제(실험 편의: 기본 False)
USE_DEBOUNCE       = False
DEBOUNCE_WINDOW_S  = 10.0
DEBOUNCE_MIN_HITS  = 2
# =============================

# 모델/전처리 로드
preproc = joblib.load(PREPROC_PATH)
model   = joblib.load(MODEL_PATH)
classes = list(model.classes_)
ATTACK_IDX = classes.index("attack") if "attack" in classes else (1 if len(classes) > 1 else 0)
THRESH = float(THRESH_PATH.read_text().strip()) if THRESH_PATH.exists() else 0.5

# 전처리 입력 컬럼(학습 당시와 같아야 함)
try:
    CAT_COLS = list(preproc.transformers_[1][2])
    NUM_COLS = list(preproc.transformers_[0][2])
except Exception:
    CAT_COLS = ["protocol_type", "service", "flag"]
    NUM_COLS = [
        "duration","src_bytes","dst_bytes","land","wrong_fragment","urgent","hot","num_failed_logins",
        "logged_in","num_compromised","root_shell","su_attempted","num_root","num_file_creations",
        "num_shells","num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
        "srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate",
        "diff_srv_rate","srv_diff_host_rate","dst_host_count","dst_host_srv_count",
        "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
        "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
        "dst_host_rerror_rate","dst_host_srv_rerror_rate"
    ]

flow_table = FlowTable(window_sec=WINDOW_SEC)
recent_hits = {}  # 디바운스용: key -> (count, last_ts)

# ---- 파일로 한 줄 기록(날짜별 파일) ----
def write_alert_file(event: dict):
    day = datetime.fromtimestamp(event["ts"], timezone.utc).strftime("%Y%m%d")
    path = LOGDIR / f"alerts-{day}.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")

def make_canonical_key(pkt):
    ip = pkt.getlayer(IP)
    if ip is None:
        return None, None

    proto_text = proto_to_text(ip.proto)
    if pkt.haslayer(TCP):
        sport = int(pkt[TCP].sport); dport = int(pkt[TCP].dport)
    elif pkt.haslayer(UDP):
        sport = int(pkt[UDP].sport); dport = int(pkt[UDP].dport)
    else:
        sport = 0; dport = 0

    key, assumed_dir = canonical_5tuple(ip.src, sport, ip.dst, dport, proto_text)

    # 실제 방향 확인
    if ip.src == key[0] and ip.dst == key[2] and sport == key[1] and dport == key[3]:
        direction = "src"
    elif ip.src == key[2] and ip.dst == key[0] and sport == key[3] and dport == key[1]:
        direction = "dst"
    else:
        direction = assumed_dir
    return key, direction

def pkt_cb(pkt):
    # 1) IP 분절(테어드롭류) 제외
    if EXCLUDE_IP_FRAGMENTS and pkt.haslayer(IP):
        ip_layer = pkt[IP]
        if getattr(ip_layer, "frag", 0) > 0 or (getattr(ip_layer, "flags", 0) & 0x1):
            return

    key_dir = make_canonical_key(pkt)
    if key_dir is None:
        return
    key, direction = key_dir
    if key is None:
        return

    # 2) 멀티캐스트 목적지 제외 (mDNS/SSDP 등)
    if EXCLUDE_MULTICAST:
        try:
            if ipaddress.ip_address(key[2]).is_multicast:
                return
        except Exception:
            pass

    # 3) DNS 제외(선택)
    if EXCLUDE_DNS and key[4] in ("tcp", "udp") and int(key[3]) == 53:
        return

    # 4) 바이트/플래그 누적
    if pkt.haslayer(TCP):
        flags = set(); f = pkt[TCP].flags
        if (f & 0x02) and not (f & 0x10): flags.add("S")       # SYN only
        if (f & 0x12) == 0x12: flags.add("S"); flags.add("A")  # SYN+ACK
        if f & 0x01: flags.add("F")                            # FIN
        if f & 0x04: flags.add("R")                            # RST
        flow_table.update(key, len(pkt), direction, key[4], tcp_flags=flags)
    elif pkt.haslayer(UDP):
        flow_table.update(key, len(pkt), direction, key[4], tcp_flags=None)
    else:
        flow_table.update(key, len(pkt), direction, key[4], tcp_flags=None)

    # 5) 만료된 플로우 → 전처리 → 모델 추론 → 이벤트 만들기
    for k, feat in flow_table.expire_and_yield():
        # (A) 학습 때 쓰인 원본 컬럼 스키마로 정리
        row = {c: feat.get(c, "other") for c in CAT_COLS}
        row.update({c: float(feat.get(c, 0.0)) for c in NUM_COLS})

        X = pd.DataFrame([row])
        try:
            Xt = preproc.transform(X)
        except Exception as e:
            print("[PreprocError]", e, "cols_in:", list(X.columns))
            continue

        proba = float(model.predict_proba(Xt)[0, ATTACK_IDX])
        is_attack = proba >= THRESH

        # (B) 심각도(severity) 간단 규칙
        if   proba >= 0.60: severity = "critical"
        elif proba >= 0.30: severity = "warning"
        else:               severity = "info"

        # (C) 이벤트 구성 (필요한 핵심 피처만 요약)
        event = {
            "ts": time.time(),
            "severity": severity,
            "key": {"src": k[0], "sport": k[1], "dst": k[2], "dport": k[3], "proto": k[4]},
            "score": proba,
            "threshold": THRESH,
            "label": "attack" if is_attack else "normal",
            "reason": "score>=threshold" if is_attack else "score<threshold",
            "features": {
                "protocol_type": row.get("protocol_type"),
                "service": row.get("service"),
                "flag": row.get("flag"),
                "duration": row.get("duration"),
                "src_bytes": row.get("src_bytes"),
                "dst_bytes": row.get("dst_bytes"),
                "count": row.get("count"),
                "srv_count": row.get("srv_count")
            }
        }

        # (D) 파일에 저장(날짜별 JSONL)
        write_alert_file(event)

        # (E) 콘솔 출력(원하면 꺼도 됨)
        allow_alert = True
        if USE_DEBOUNCE:
            now = time.time()
            cnt, last = recent_hits.get(k, (0, 0))
            cnt = cnt + 1 if now - last <= DEBOUNCE_WINDOW_S else 1
            recent_hits[k] = (cnt, now)
            allow_alert = (not is_attack) or (cnt >= DEBOUNCE_MIN_HITS)

        if PRINT_ALERT and is_attack and allow_alert:
            print("[ALERT]", event)

def main():
    print(f"[INFO] iface={IFACE} window={WINDOW_SEC}s threshold={THRESH}")
    print(f"[INFO] expected raw cols -> cat:{len(CAT_COLS)} num:{len(NUM_COLS)} total:{len(CAT_COLS)+len(NUM_COLS)}")
    print(f"[INFO] options: EXCLUDE_DNS={EXCLUDE_DNS} EXCLUDE_MULTICAST={EXCLUDE_MULTICAST} "
          f"EXCLUDE_IP_FRAGMENTS={EXCLUDE_IP_FRAGMENTS} USE_DEBOUNCE={USE_DEBOUNCE} "
          f"({DEBOUNCE_MIN_HITS} hits in {DEBOUNCE_WINDOW_S}s)")
    sniff(prn=pkt_cb, store=False, iface=IFACE)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[INFO] stopped.")

