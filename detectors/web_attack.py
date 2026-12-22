"""Scenario 5 (optional): Web Attack Detection - SQL injection and XSS from an HTTP access log.
Format: epoch|client_ip|method|path|query|status  (written by tools/webapp_vuln.py; adapt _parse_line
for a real server's combined log format if used against something other than the lab app)."""
import os, re, sys, urllib.parse
from collections import defaultdict
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.alert import Alert, save_alerts

MITRE_WEB = {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"}
SQLI_PATTERNS = [(r"'\s*or\s*'?\d*'?\s*=\s*'?\d*", "OWASP A03:2021 Injection", "tautology (' OR '1'='1)"),
                 (r"\bunion\b.{0,40}\bselect\b", "OWASP A03:2021 Injection", "UNION SELECT"),
                 (r"--|#\s*$|/\*", "OWASP A03:2021 Injection", "SQL comment to truncate the query"),
                 (r";\s*(drop|delete|update|insert)\b", "OWASP A03:2021 Injection", "stacked destructive statement"),
                 (r"\bsleep\s*\(|\bwaitfor\s+delay\b|\bbenchmark\s*\(", "OWASP A03:2021 Injection", "time-based blind injection")]
XSS_PATTERNS = [(r"<script\b", "OWASP A03:2021 Injection (XSS)", "<script> tag"),
                (r"on(error|load|click|mouseover)\s*=", "OWASP A03:2021 Injection (XSS)", "inline event handler"),
                (r"javascript\s*:", "OWASP A03:2021 Injection (XSS)", "javascript: URI"),
                (r"<img\b[^>]*\bsrc\b", "OWASP A03:2021 Injection (XSS)", "<img src=...> injection"),
                (r"document\.(cookie|location)", "OWASP A03:2021 Injection (XSS)", "cookie/location theft attempt")]
WINDOW = 60     # seconds; >=1 hit from one source in this window is enough (payload itself is the evidence)

def _decode(q): 
    try: return urllib.parse.unquote_plus(q)
    except Exception: return q

def parse_access_log(path):
    ev = []
    with open(path) as fh:
        for line in fh:
            p = line.rstrip("\n").split("|")
            if len(p) != 6: continue
            try:
                ev.append({"time": datetime.fromtimestamp(float(p[0]), timezone.utc).replace(tzinfo=None),
                          "ip": p[1], "method": p[2], "path": p[3], "query": _decode(p[4]), "status": p[5]})
            except ValueError:
                continue
    return ev

def _match(text, patterns):
    low = text.lower()
    return [(cat, why) for pat, cat, why in patterns if re.search(pat, low)]

def detect(events, window=WINDOW):
    by_src = defaultdict(list)
    for e in events:
        hits = _match(e["query"], SQLI_PATTERNS + XSS_PATTERNS)
        if hits: by_src[e["ip"]].append((e, hits))
    alerts = []
    for ip, hits in by_src.items():
        hits.sort(key=lambda x: x[0]["time"])
        cats = sorted({c for _, h in hits for c, _ in h})
        kind = "SQL Injection" if any(c.startswith("OWASP A03:2021 Injection") and "XSS" not in c for c in cats) else "XSS"
        if any("XSS" in c for c in cats) and any("XSS" not in c for c in cats): kind = "SQL Injection + XSS"
        alerts.append(Alert(
            alert_type=f"Web Attack ({kind})", severity="high" if len(hits) >= 3 else "medium",
            src=ip, dst=hits[0][0]["path"], first_seen=hits[0][0]["time"].isoformat(), last_seen=hits[-1][0]["time"].isoformat(),
            reason=f"{ip} sent {len(hits)} request(s) with {kind.lower()} payloads to {sorted({h[0]['path'] for h in hits})}",
            evidence=[f"{e['time'].isoformat()} {e['method']} {e['path']}?{e['query'][:120]} [{why}]" for e, h in hits[:6] for _, why in h[:1]],
            iocs={"ip": [ip], "path": sorted({h[0]["path"] for h in hits})},
            mitre=[MITRE_WEB], extra={"owasp": cats, "requests": len(hits), "distinct_patterns": len(cats)}))
    return alerts

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(); ap.add_argument("logfile"); ap.add_argument("--out", default="output/web_alerts.json")
    a = ap.parse_args()
    al = detect(parse_access_log(a.logfile)); save_alerts(al, a.out)
    for x in al:
        print(f"[{x.severity.upper()}] {x.alert_id} {x.alert_type}: {x.reason}")
        for e in x.evidence: print("     -", e)
    print(f"{len(al)} alert(s) -> {a.out}")
