"""Scenario 1: SSH brute-force detection from Ubuntu /var/log/auth.log.
Detects >= THRESHOLD failures from one source IP within WINDOW seconds, then
checks whether the same IP later authenticated successfully (compromise)."""
import re, sys, os
from datetime import datetime, timedelta
from collections import defaultdict
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.alert import Alert, MITRE, save_alerts

# Supports classic syslog ("Nov 12 14:34:48") AND ISO-8601 ("2026-11-12T14:34:48.179073+00:00")
RE_COMMON = (r'^(?P<ts>\d{4}-\d{2}-\d{2}T\S+|\w{3}\s+\d+\s[\d:]{8})\s(?P<host>\S+)\ssshd(?:-session)?\[\d+\]:\s')
IP_PAT = r'(?P<ip>[0-9a-fA-F:.]+)'   # IPv4 or IPv6
RE_FAIL = re.compile(RE_COMMON + r'Failed (?P<method>\w+) for (?:invalid user )?(?P<user>\S+) from ' + IP_PAT + r' port (?P<port>\d+)')
RE_OK   = re.compile(RE_COMMON + r'Accepted (?P<method>\w+) for (?P<user>\S+) from ' + IP_PAT + r' port (?P<port>\d+)')

def norm_ip(ip):
    return "127.0.0.1" if ip in ("::1", "127.0.0.1") else ip   # same host = one source

def parse_ts(s, year):
    if s[0].isdigit():                                   # ISO-8601
        return datetime.fromisoformat(s).replace(tzinfo=None)
    return datetime.strptime(f"{year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")

def parse_auth_log(path, year=None):
    year = year or datetime.now().year
    events = []
    with open(path, errors="replace") as f:
        for n, line in enumerate(f, 1):
            for kind, rx in (("fail", RE_FAIL), ("ok", RE_OK)):
                m = rx.match(line)
                if m:
                    d = m.groupdict()
                    events.append({"kind": kind, "time": parse_ts(d["ts"], year), "host": d["host"],
                                   "user": d["user"], "ip": norm_ip(d["ip"]), "port": d["port"],
                                   "line_no": n, "raw": line.strip()})
    return sorted(events, key=lambda e: e["time"])

def detect(events, threshold=5, window=60, success_horizon=600):
    """Group failures per IP into episodes; one alert per episode."""
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)
    alerts = []
    win = timedelta(seconds=window)
    for ip, evs in by_ip.items():
        fails = [e for e in evs if e["kind"] == "fail"]
        oks = [e for e in evs if e["kind"] == "ok"]
        in_burst = set()
        lo = 0
        for hi in range(len(fails)):
            while fails[hi]["time"] - fails[lo]["time"] > win:
                lo += 1
            if hi - lo + 1 >= threshold:
                in_burst.update(range(lo, hi + 1))
        episodes, cur = [], []
        for i in sorted(in_burst):
            if cur and fails[i]["time"] - cur[-1]["time"] > win:
                episodes.append(cur); cur = []
            cur.append(fails[i])
        if cur:
            episodes.append(cur)
        for ep in episodes:
            start, end = ep[0]["time"], ep[-1]["time"]
            dur = max((end - start).total_seconds(), 1)
            users = sorted({e["user"] for e in ep})
            later_ok = [o for o in oks if end <= o["time"] <= end + timedelta(seconds=success_horizon)]
            alert = Alert(
                alert_type="SSH Brute Force", severity="high", src=ip, dst=ep[0]["host"],
                first_seen=start.isoformat(), last_seen=end.isoformat(),
                reason=f"{len(ep)} failed SSH logins from {ip} within {int(dur)}s (threshold {threshold}/{window}s)",
                evidence=[e["raw"] for e in ep[:5]],
                iocs={"ip": [ip], "usernames": users},
                mitre=[MITRE["ssh_bruteforce"]],
                extra={"attempts": len(ep), "attempts_per_min": round(len(ep) / dur * 60, 1),
                       "targeted_accounts": users, "successful_login_after": False})
            if later_ok:
                alert.severity = "critical"
                alert.alert_type = "SSH Brute Force followed by Successful Login"
                alert.mitre.append(MITRE["ssh_compromise"])
                alert.extra["successful_login_after"] = True
                alert.extra["compromised_account"] = later_ok[0]["user"]
                alert.extra["login_time"] = later_ok[0]["time"].isoformat()
                alert.evidence.append(later_ok[0]["raw"])
                alert.reason += f"; successful login as '{later_ok[0]['user']}' at {later_ok[0]['time'].isoformat()}"
            alerts.append(alert)
    return alerts

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("logfile"); ap.add_argument("--year", type=int)
    ap.add_argument("--threshold", type=int, default=5); ap.add_argument("--window", type=int, default=60)
    ap.add_argument("--out", default="output/ssh_alerts.json")
    a = ap.parse_args()
    al = detect(parse_auth_log(a.logfile, a.year), a.threshold, a.window)
    save_alerts(al, a.out)
    for x in al:
        print(f"[{x.severity.upper()}] {x.alert_id} {x.alert_type}: {x.reason}")
    print(f"{len(al)} alert(s) -> {a.out}")
