# 졸업작품: 머신러닝 기반 NIDS (RandomForest + NSL-KDD)

## 1. 목표
간단한 설명...

## 2. 데이터
- NSL-KDD 사용 (train/test)
- 전처리: (카테고리 인코딩, 수치 정규화 등)

## 3. 모델
- RandomForest (n_estimators=200)
- 학습 환경: Python 3.x, scikit-learn x.x

## 4. 평가 결과
- Threshold: X.XX
- ROC AUC: ...
- Precision/Recall/F1: (붙여넣기 classification_report.json 요약)
- 혼동행렬: `confusion.png`

## 5. 실시간 데모
- 환경: VM 인터페이스 ens33, tcpreplay로 pcap 재생
- 시연 절차: 1) 서비스 시작 2) replay_demo.sh 3) 대시보드 확인

## 6. 오탐·미탐 분석
- `reports/mistakes.csv` 중 중요 사례 3개 (원인 분석 포함)

## 7. 보완·향후 작업
- IP fragment 재조립, ARP 스푸핑 룰 강화, 더 큰 학습셋으로 재학습 등

## 8. 결론
- 한두 문장 요약

