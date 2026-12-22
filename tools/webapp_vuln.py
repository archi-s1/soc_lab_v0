"""LAB-ONLY vulnerable web app (optional Scenario 5: Web Attack Detection).
/search?q=   - deliberately vulnerable to SQL-injection-STYLE input (no real DB: it just checks for SQLi
               syntax in the query and echoes a canned "match" so an attacker payload looks like it worked)
/comment?msg= - reflects the message unescaped (XSS) into the HTML response, like a vulnerable guestbook
Every request is logged to access.log in a simple pipe format detectors/web_attack.py reads:
  epoch|client_ip|method|path|query|status
Run: python3 tools/webapp_vuln.py --port 5000 --log data/web_access.log
Then attack it yourself, e.g.:
  curl "http://127.0.0.1:5000/search?q=admin' OR '1'='1"
  curl "http://127.0.0.1:5000/search?q=1 UNION SELECT username,password FROM users--"
  curl "http://127.0.0.1:5000/comment?msg=<script>alert(1)</script>"
and benign traffic that should NOT alert:
  curl "http://127.0.0.1:5000/search?q=laptop"
  curl "http://127.0.0.1:5000/comment?msg=great%20product!"
"""
import argparse, os, time
from flask import Flask, request, Response

ap = argparse.ArgumentParser(); ap.add_argument("--port", type=int, default=5000); ap.add_argument("--log", default="data/web_access.log")
ap.add_argument("--host", default="127.0.0.1")
a = ap.parse_args()
os.makedirs(os.path.dirname(a.log) or ".", exist_ok=True)
app = Flask(__name__)
CATALOG = ["laptop", "mouse", "keyboard", "monitor", "webcam"]

def log(path, query, status):
    with open(a.log, "a") as fh:
        fh.write(f"{time.time():.6f}|{request.remote_addr}|{request.method}|{path}|{query}|{status}\n")

@app.route("/search")
def search():
    q = request.args.get("q", "")
    status = 200
    if "'" in q or '"' in q or "--" in q or " or " in q.lower() or " union " in q.lower():
        body = f"<h1>Search error</h1><p>SQL syntax near: {q}</p>"      # looks like a successful injection
    else:
        hits = [c for c in CATALOG if q.lower() in c] or ["no results"]
        body = f"<h1>Results for {q}</h1><ul>" + "".join(f"<li>{h}</li>" for h in hits) + "</ul>"
    log("/search", q, status); return Response(body, mimetype="text/html")

@app.route("/comment")
def comment():
    msg = request.args.get("msg", ""); log("/comment", msg, 200)
    return Response(f"<h1>Thanks for your comment</h1><div class='comment'>{msg}</div>", mimetype="text/html")

@app.route("/health")
def health(): log("/health", "", 200); return "ok"

if __name__ == "__main__":
    print(f"vulnerable lab app on http://{a.host}:{a.port} (logging to {a.log}) - LAB USE ONLY, do not expose")
    app.run(host=a.host, port=a.port)
