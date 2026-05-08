# NIDS-Project (졸작)

Network Intrusion Detection System using Random Forest and NSL-KDD dataset

## 📁 프로젝트 구조

```
NIDS-project/
├── src/                    # 소스 코드
│   ├── train_nsl_kdd_rf.py    # 모델 학습
│   ├── realtime_nids_rf.py    # 실시간 탐지
│   ├── evaluate_and_report.py  # 모델 평가
│   ├── feature_extractor.py    # 특징 추출
│   └── utils.py               # 유틸리티 함수
├── scripts/                # 실행 스크립트
├── notebooks/              # Jupyter 노트북 분석
├── reports/                # 분석 결과 및 리포트
├── docs/                   # 문서
├── data/                   # 데이터셋 (git에서 제외)
├── models/                 # 학습된 모델 (git에서 제외)
├── logs/                   # 로그 파일 (git에서 제외)
└── requirements.txt        # 패키지 의존성
```

## 🚀 간단 실행

1. 가상환경 생성 및 패키지 설치:
   ```bash
   python3 -m venv ~/nids-venv
   source ~/nids-venv/bin/activate
   pip install -r requirements.txt
   ```

2. 데이터 (NSL-KDD, pcap 등)를 data/ 폴더에 복사

3. 학습:
   ```bash
   python3 src/train_nsl_kdd_rf.py
   ```

4. 실시간 실행:
   ```bash
   sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which python3))
   python3 src/realtime_nids_rf.py
   ```

## 📝 Git 사용 시 주의사항

`.gitignore`에 다음 항목들이 제외되어 있습니다:
- `data/` - 대용량 데이터셋
- `models/` - 학습된 모델 파일
- `logs/` - 로그 파일

**초기 설정 시 필요한 작업:**
1. `data/NSL-KDD/` 폴더에 NSL-KDD 데이터셋 다운로드
2. `data/pcap_samples/` 폴더에 pcap 파일 추가
3. 모델 학습 실행
