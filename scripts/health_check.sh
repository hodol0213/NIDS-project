#!/usr/bin/env bash
# NIDS 상태 요약을 한눈에 보기 위한 헬스체크

set -e

echo "=== NIDS Health Check ==="

# 1) NIDS 프로세스/서비스 상태
if command -v systemctl >/dev/null 2>&1; then
  echo "[Service] nids.service:"
  if systemctl is-active --quiet nids.service; then
    echo "  -> active (running)"
  else
    echo "  -> NOT running (systemctl start nids.service 로 시작 가능)"
  fi
else
  echo "[Process] (systemd 미사용) 프로세스 검색:"
  pgrep -fl "realtime_nids_rf.py" || echo "  -> 실행 중인 NIDS 프로세스 없음"
fi

# 2) 최신 알람 파일과 마지막 5줄
LOGDIR="$HOME/nids-env/NIDS-project/logs"
LATEST_FILE=$(ls -1 "$LOGDIR"/alerts-*.jsonl 2>/dev/null | tail -n 1 || true)

echo "[Logs]"
if [[ -n "$LATEST_FILE" && -f "$LATEST_FILE" ]]; then
  echo "  최신 파일: $LATEST_FILE"
  echo "  마지막 5줄:"
  tail -n 5 "$LATEST_FILE"
else
  echo "  알람 파일이 아직 없습니다."
fi

# 3) 대시보드 안내
echo "[Dashboard]"
echo "  -> 실행:  python ~/nids-env/NIDS-project/src/alert_dashboard.py"
echo "  -> 접속:  http://<VM-IP>:5001  (VM IP는 'ip -o -4 addr' 로 확인)"

