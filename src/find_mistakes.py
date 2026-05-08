# find_mistakes.py (간단)
import pandas as pd, joblib
from pathlib import Path
BASE = Path.home()/"nids-env"/"NIDS-project"
pre = joblib.load(BASE/"models"/"preprocessor.joblib")
clf = joblib.load(BASE/"models"/"rf_model.joblib")
threshold = float((BASE/"models"/"threshold.txt").read_text().strip())
df = pd.read_csv(BASE/"data"/"NSL-KDD"/"KDDTest+_bin.csv")
X = df.drop(columns=["label"])
Xt = pre.transform(X)
proba = clf.predict_proba(Xt)[:, list(clf.classes_).index("attack")]
pred = (proba >= threshold)
df['pred'] = pred
df['score'] = proba
mistakes = df[df['pred'] != (df['label']=="attack")]
mistakes.to_csv(BASE/"reports"/"mistakes.csv", index=False)
print("Saved mistakes:", BASE/"reports"/"mistakes.csv")

