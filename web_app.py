"""
Web version of the URL Threat Detection System (Flask).

Local run:
    pip install flask scikit-learn joblib
    python train_model.py
    python web_app.py
Then open http://127.0.0.1:5000 in a browser.

Online deployment (Render / Railway / PythonAnywhere):
    Start command: gunicorn web_app:app
    The platform provides a public link anyone can open.
"""

import os

from flask import Flask, render_template_string, request

from url_checker import analyze_url, get_history, save_history

app = Flask(__name__)

PAGE = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>URL Threat Detection and Cybersecurity Analysis System</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; background:#eef4f8; margin:0; color:#12355b; }
  header { background:#12355b; color:white; padding:28px 24px; }
  header h1 { margin:0 0 6px; font-size:30px; }
  header p { margin:0; color:#d6e6f2; }
  main { max-width:860px; margin:24px auto; padding:0 16px 40px; }
  .card { background:white; border-radius:12px; padding:20px; margin-bottom:18px;
          box-shadow:0 2px 10px rgba(18,53,91,.08); }
  form { display:flex; gap:10px; flex-wrap:wrap; }
  input[type=text] { flex:1; min-width:260px; padding:12px; font-size:16px;
                     border:1px solid #b8c9d9; border-radius:8px; }
  button { background:#0e7c7b; color:white; border:0; padding:12px 22px;
           font-size:16px; border-radius:8px; cursor:pointer; }
  .normal { color:#067647; } .suspicious { color:#b42318; }
  table { width:100%; border-collapse:collapse; font-size:14px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid #e3ecf3; word-break:break-all; }
  .note { color:#475467; font-size:13px; font-style:italic; }
</style>
</head>
<body>
<header>
  <h1>URL Threat Detection</h1>
  <p>Cybersecurity Analysis System &bull; Rule-based checks + Machine Learning</p>
</header>
<main>
  <div class="card">
    <form method="post">
      <input type="text" name="url" placeholder="Enter website URL, e.g. www.google.com"
             value="{{ url or '' }}" required>
      <button type="submit">Analyse URL</button>
    </form>
  </div>

  {% if error %}
  <div class="card"><h2 class="suspicious">Invalid URL</h2><p>{{ error }}</p></div>
  {% endif %}

  {% if result %}
  <div class="card">
    <h2 class="{{ 'suspicious' if result.result == 'Suspicious URL' else 'normal' }}">
      {{ result.result }}</h2>
    <p><strong>Risk Score:</strong> {{ result.risk_score }}/100 &bull;
       <strong>Risk Level:</strong> {{ result.risk_level }} &bull;
       <strong>Rule-based Score:</strong> {{ result.rule_score }}/100</p>
    <p><strong>Machine Learning:</strong> {{ result.ml_text }}</p>
    <p>{{ result.warning }}</p>
    <h3>Detected Indicators</h3>
    <ul>{% for item in result.indicators %}<li>{{ item }}</li>{% endfor %}</ul>
  </div>
  {% endif %}

  {% if history %}
  <div class="card">
    <h3>Analysis History</h3>
    <table>
      <tr><th>Date / Time</th><th>URL</th><th>Result</th><th>Score</th><th>Level</th></tr>
      {% for row in history %}
      <tr><td>{{ row[0] }}</td><td>{{ row[1] }}</td><td>{{ row[2] }}</td>
          <td>{{ row[3] }}</td><td>{{ row[4] }}</td></tr>
      {% endfor %}
    </table>
  </div>
  {% endif %}

  <p class="note">Note: Normal does not guarantee safety. Suspicious does not prove a
  website is malicious. Never open suspicious links for testing.</p>
</main>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    url = ""
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        analysis = analyze_url(url)
        if analysis.get("valid"):
            result = analysis
            save_history(analysis)
        else:
            error = analysis.get("error", "Please enter a valid URL.")
    return render_template_string(PAGE, result=result, error=error, url=url,
                                  history=get_history(limit=10))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
