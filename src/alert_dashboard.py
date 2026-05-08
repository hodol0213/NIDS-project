# ~/nids-env/NIDS-project/src/alert_dashboard.py
from flask import Flask, jsonify, render_template_string, request
from pathlib import Path
from datetime import datetime, timezone
import json
import glob

BASE = Path.home() / "nids-env" / "NIDS-project"
LOGDIR = BASE / "logs"
app = Flask(__name__)

PAGE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>NIDS Alerts</title>
  <style>
    body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 24px; }
    h1 { margin: 0 0 12px 0; }
    .toolbar { margin-bottom: 16px; }
    .alert { border: 1px solid #ddd; border-left: 6px solid #999; padding: 12px; margin-bottom: 10px; border-radius: 8px; }
    .sev-critical { border-left-color: #d62828; background: #fff5f5; }
    .sev-warning  { border-left-color: #f77f00; background: #fffaf2; }
    .sev-info     { border-left-color: #3a86ff; background: #f3f7ff; }
    .key { font-family: monospace; }
    .meta { color: #666; font-size: 0.9em; }
  </style>
</head>
<body>
  <h1>NIDS Alerts</h1>
  <div class="toolbar">
    <form method="get">
      최근 개수: <input type="number" name="n" value="{{n}}" min="1" max="500">
      <button type="submit">새로고침</button>
    </form>
    <div class="meta">파일: {{fname or '없음'}}</div>
  </div>

  {% for a in alerts %}
    <div class="alert sev-{{a.severity}}">
      <div><strong>[{{a.severity|upper}}] {{a.label}}</strong> — score={{'%.3f'|format(a.score)}} (th={{'%.3f'|format(a.threshold)}})</div>
      <div class="key">{{a.key.src}}:{{a.key.sport}} → {{a.key.dst}}:{{a.key.dport}} ({{a.key.proto}})</div>
      <div class="meta">{{a.ts_human}} | reason={{a.reason}} | service={{a.features.service}} | flag={{a.features.flag}}</div>
    </div>
  {% endfor %}
</body>
</html>
"""

def _latest_alerts_file():
    files = sorted(glob.glob(str(LOGDIR / "alerts-*.jsonl")))
    return Path(files[-1]) if files else None

def read_last_alerts(n=50):
    p = _latest_alerts_file()
    if not p or not p.exists():
        return [], None
    lines = p.read_text(encoding="utf-8").splitlines()
    lines = lines[-n:]
    out = []
    for ln in reversed(lines):  # 최신순
        try:
            ev = json.loads(ln)
            ev["ts_human"] = datetime.fromtimestamp(ev["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            out.append(ev)
        except Exception:
            continue
    return out, p.name

@app.route("/")
def home():
    n = int(request.args.get("n", 50))
    alerts, fname = read_last_alerts(n)
    return render_template_string(PAGE, alerts=alerts, n=n, fname=fname)

@app.route("/api/alerts")
def api_alerts():
    n = int(request.args.get("n", 50))
    alerts, fname = read_last_alerts(n)
    return jsonify({"file": fname, "alerts": alerts})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)

