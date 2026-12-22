"""Forward alerts (and optionally raw logs) to Splunk's HTTP Event Collector (HEC).
Splunk itself is used only as the investigation/search UI, per the synopsis - all detection logic stays
in Python; this script just ships the Python layer's output into Splunk so it can be searched/dashboarded.

Setup (Splunk Free, one machine):
  1. Install Splunk Free: https://www.splunk.com/en_us/download/splunk-enterprise.html (the free license covers this)
  2. Settings -> Data inputs -> HTTP Event Collector -> New Token; enable HEC; note the token and port (default 8088)
  3. python3 tools/splunk_forward.py --alerts output/all_alerts.json --token <TOKEN> --index soclab
  4. In Splunk: index=soclab | stats count by alert_type, severity   (see SPLUNK.md for more searches)

Without a running Splunk (e.g. not permitted in the lab), --dry-run prints exactly what would be sent so the
rest of the pipeline can still be demonstrated and tested."""
import argparse, json, sys, time, urllib.error, urllib.request

def to_hec_events(alerts, index, source):
    out = []
    for a in alerts:
        try:
            t = time.mktime(time.strptime(a["first_seen"][:19], "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            t = time.time()
        out.append({"time": t, "index": index, "source": source, "sourcetype": "soclab:alert", "event": a})
    return out

def send(events, url, token, batch_size=50, retries=3, backoff=2, post=None, verify=True):
    post = post or _post
    sent = 0
    for i in range(0, len(events), batch_size):
        chunk = events[i:i + batch_size]
        body = "\n".join(json.dumps(e) for e in chunk).encode()
        for attempt in range(retries):
            try:
                post(url, body, {"Authorization": f"Splunk {token}", "Content-Type": "application/json"}, verify)
                sent += len(chunk); break
            except Exception as e:
                if attempt == retries - 1: raise RuntimeError(f"HEC send failed after {retries} attempts: {e}")
                time.sleep(backoff * (attempt + 1))
    return sent

def _post(url, body, headers, verify):
    import ssl
    ctx = ssl.create_default_context()
    if not verify: ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
        if r.status >= 300: raise urllib.error.HTTPError(url, r.status, "HEC rejected batch", r.headers, None)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", default="output/all_alerts.json")
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--token"); ap.add_argument("--index", default="soclab"); ap.add_argument("--source", default="soc_lab")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (self-signed Splunk cert)")
    ap.add_argument("--dry-run", action="store_true", help="print the HEC payload instead of sending it")
    a = ap.parse_args()
    with open(a.alerts) as fh: alerts = json.load(fh)
    events = to_hec_events(alerts, a.index, a.source)
    if a.dry_run or not a.token:
        if not a.dry_run: print("no --token given; printing payload instead of sending (use --dry-run to silence this note)", file=sys.stderr)
        print(json.dumps(events, indent=2)[:4000]); print(f"\n{len(events)} event(s) would be sent to https://{a.host}:{a.port}/services/collector")
        sys.exit(0)
    url = f"https://{a.host}:{a.port}/services/collector"
    n = send(events, url, a.token, verify=not a.insecure)
    print(f"sent {n} event(s) to {url} (index={a.index})")
