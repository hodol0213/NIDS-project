#!/usr/bin/env bash
# 공격 PCAP들을 지정한 인터페이스로 빠르게 재생(데모용)
# 사용 전: IFACE 값을 NIDS가 듣는 NIC 이름으로 맞추세요 (예: ens33)

set -e

# 1) 인터페이스 이름 설정 (NIDS의 IFACE와 동일해야 함)
IFACE="ens33"

# 2) PCAP들이 있는 폴더
PCAP_DIR="$HOME/nids-env/NIDS-project/data/pcap_samples"

# 3) 재생 함수(반복/속도/파일 경로)
replay() {
  local name="$1"
  local file="$2"
  local loop="${3:-3}"  # 기본 반복 3회
  if [[ ! -f "$file" ]]; then
    echo "[!] 파일이 없어요: $file"
    return 1
  fi
  echo
  echo "[*] Replaying: $name"
  echo "    -> iface=$IFACE, loop=$loop, topspeed"
  sudo tcpreplay --intf1="$IFACE" --topspeed --loop="$loop" "$file"
}

echo "=== NIDS 데모: 공격 PCAP 재생 시작 ==="
echo "[i] 인터페이스: $IFACE"
echo "[i] PCAP 폴더 : $PCAP_DIR"

# 4) 원하는 공격 시나리오들을 나열 (원하지 않으면 주석 처리)
replay "Slammer(UDP 1434 웜)"       "$PCAP_DIR/slammer.pcap"             5
replay "Teardrop(IP fragmentation)" "$PCAP_DIR/attack_teardrop.cap"      3
replay "ARP Storm(L2, 기본은 무시)" "$PCAP_DIR/arp-storm.pcap"           2
# 필요하면 추가:
# replay "Nmap 스캔"                "$PCAP_DIR/NMap-Captures"            2
# replay "HTTP 정상 트래픽"         "$PCAP_DIR/normal_http.cap"          2

echo
echo "=== 완료! (대시보드/로그에서 ALERT를 확인하세요) ==="
echo "대시보드 예: http://<VM-IP>:5001"

