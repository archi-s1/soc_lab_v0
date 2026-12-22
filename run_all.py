
import argparse, json, os, sys
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common.alert import Alert, save_alerts
from common.evidence import add_to_manifest
from detectors import ssh_bruteforce, port_scan, reverse_shell as rs, c2_beacon as c2, web_attack as web
from analysis import baseline as bl
from common.rules import load_rules

def _t(s): return datetime.fromisoformat(s)
def parse_since(s):
    """Accepts 2026-11-16T20:38:00 (UTC), '2026-11-16 20:38:00', or the output of `date -u`."""
    s = s.strip()
    try: return datetime.strptime(s, "%a %b %d %H:%M:%S UTC %Y")
    except ValueError: pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d.astimezone(timezone.utc).replace(tzinfo=None) if d.tzinfo else d
    except ValueError:
        sys.exit("--since must look like 2026-11-16T20:38:00 (UTC time of the start of your test)")
def _uniq_mitre(*alerts):
    seen, out = set(), []
    for a in alerts:
        for m in a.mitre:
            if m["id"] not in seen:
                seen.add(m["id"]); out.append(m)
    return out

def correlate(alerts, horizon=3600):
    """Same source did recon (port scan) then credential attack (SSH brute force)."""
    out = []
    scans = [a for a in alerts if a.alert_type == "Port Scan"]
    sshs = [a for a in alerts if a.alert_type.startswith("SSH Brute Force")]
    for s in scans:
        for b in sshs:
            if s.src != b.src:
                continue
            gap = _t(b.first_seen) - _t(s.first_seen)
            if timedelta(0) <= gap <= timedelta(seconds=horizon):
                out.append(Alert(
                    alert_type="Multi-Stage Attack: Recon -> Credential Access", severity="critical",
                    src=s.src, dst=s.dst, first_seen=s.first_seen, last_seen=b.last_seen,
                    reason=f"{s.src} port-scanned {s.dst} then brute-forced SSH {round(gap.total_seconds())}s later"
                           + ("; login SUCCEEDED" if b.extra.get("successful_login_after") else ""),
                    evidence=[f"{s.alert_id}: {s.reason}", f"{b.alert_id}: {b.reason}"],
                    iocs={"ip": [s.src]}, mitre=_uniq_mitre(s, b), extra={"linked_alerts": [s.alert_id, b.alert_id]}))
    return out

def correlate_killchain(alerts, horizon=3600):
    """[scan ->] brute force -> successful login -> post-exploitation back to the attacker
    (reverse shell and/or C2 beaconing whose destination is the attacker's IP, starting after the login)."""
    out = []
    ok = [a for a in alerts if a.alert_type.startswith("SSH Brute Force") and a.extra.get("login_time")]
    post_types = (rs.ALERT_TYPE, c2.ALERT_TYPE)
    scans = [a for a in alerts if a.alert_type == "Port Scan"]
    for b in ok:
        login = _t(b.extra["login_time"])
        post = sorted([r for r in alerts if r.alert_type in post_types and r.dst == b.src
                       and timedelta(0) <= _t(r.first_seen) - login <= timedelta(seconds=horizon)], key=lambda r: r.first_seen)
        if not post:
            continue
        chain = [s for s in scans if s.src == b.src and _t(s.first_seen) <= _t(b.first_seen)][:1] + [b] + post
        names = {"Port Scan": "port scan"}
        story = " -> ".join(["port scan" if x.alert_type == "Port Scan" else "SSH brute force + login as '%s'" % b.extra.get("compromised_account")
                             if x is b else "reverse shell" if x.alert_type == rs.ALERT_TYPE else "C2 beaconing" for x in chain])
        out.append(Alert(
            alert_type="Multi-Stage Attack: Full Kill Chain", severity="critical", src=b.src, dst=b.dst,
            first_seen=chain[0].first_seen, last_seen=max(x.last_seen for x in chain),
            reason=f"{b.src}: {story}; first post-exploitation activity {round((_t(post[0].first_seen) - login).total_seconds())}s after login",
            evidence=[f"{x.alert_id} [{x.first_seen}]: {x.reason}" for x in chain],
            iocs={"ip": [b.src], "account": [b.extra.get("compromised_account")], "port": sorted({p for x in post for p in x.iocs["port"]})},
            mitre=_uniq_mitre(*chain), extra={"linked_alerts": [x.alert_id for x in chain], "stages": [x.alert_type for x in chain]}))
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--auth-log"); ap.add_argument("--capture"); ap.add_argument("--hostlog"); ap.add_argument("--weblog", help="optional: web access.log for Scenario 5 (SQLi/XSS)")
    ap.add_argument("--rules", help="rule configuration JSON (e.g. tuning/rules_v2.json); default = built-in rules")
    ap.add_argument("--allow-dst", action="append", default=[]); ap.add_argument("--baseline"); ap.add_argument("--since", help="ignore auth.log events before this ISO time (UTC)")
    ap.add_argument("--year", type=int); ap.add_argument("--out", default="output/all_alerts.json")
    ap.add_argument("--manifest", default="output/evidence_manifest.json")
    ap.add_argument("--report", action="store_true", help="also build incident reports (investigation layer)")
    ap.add_argument("--report-dir", default="reports"); ap.add_argument("--enrich", action="store_true"); ap.add_argument("--min-priority", default="P4")
    a = ap.parse_args()
    alerts, inputs = [], []
    R = load_rules(a.rules)
    base = None
    if a.baseline or R["baseline"]:
        bp = a.baseline or R["baseline"]
        if not os.path.exists(bp): sys.exit(f"baseline '{bp}' not found - build it with analysis/baseline.py build (or pass --baseline)")
        with open(bp) as fh: base = json.load(fh)
    if a.auth_log:
        ev = ssh_bruteforce.parse_auth_log(a.auth_log, a.year)
        if a.since:
            ev = [e for e in ev if e["time"] >= parse_since(a.since)]
        alerts += ssh_bruteforce.detect(ev, R["ssh"]["threshold"], R["ssh"]["window"], R["ssh"]["success_horizon"]); inputs.append(a.auth_log)
    if a.capture:
        alerts += port_scan.detect(port_scan.load(a.capture), R["scan"]["port_threshold"], R["scan"]["window"], set(R["scan"]["allowlist"])); inputs.append(a.capture)
        known = set(base.get("known_destinations", [])) if base and base.get("known_destinations") else None
        host = rs.load_hostlog(a.hostlog) if a.hostlog else []
        if a.hostlog: inputs.append(a.hostlog)
        streams = rs.build_streams(rs.load_packets(a.capture))
        alerts += rs.detect(streams, host, known, set(R["revshell"]["allow_ports"]), R["revshell"]["threshold"])
        alerts += c2.detect(streams, known, set(R["beacon"]["allow_dst"]) | set(a.allow_dst), R["beacon"]["min_conn"], R["beacon"]["threshold"], R["beacon"]["gate"])
    if a.weblog:
        alerts += web.detect(web.parse_access_log(a.weblog)); inputs.append(a.weblog)
    alerts += correlate(alerts)
    alerts += correlate_killchain(alerts)
    if base and a.capture:                            # Phase 3: behavioural anomalies, linked to rule alerts
        fails = bl.auth_fail_times(a.auth_log, a.year) if a.auth_log else []
        if a.since:
            cut = (parse_since(a.since) - datetime(1970, 1, 1)).total_seconds(); fails = [f for f in fails if f >= cut]
        wins = bl.compute_windows(bl.load_flows(a.capture), fails, base["window"])
        alerts += bl.explain(bl.analyze(wins, base, R["anomaly"]["z"], R["anomaly"]["min_metrics"], set(R["anomaly"]["high_signal"]), R["anomaly"]["min_std"]), list(alerts), slack=base["window"])
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    save_alerts(alerts, a.out)
    for x in sorted(alerts, key=lambda x: x.first_seen):
        print(f"[{x.severity.upper():8}] {x.alert_id} {x.first_seen}  {x.alert_type}\n           {x.reason}")
    print(f"\n{len(alerts)} alert(s) -> {a.out}")
    if inputs:
        print("evidence integrity:")
        for p, st in add_to_manifest(inputs, a.manifest).items():
            print(f"  {'!!' if 'MODIFIED' in st else 'ok'} {p}: {st}")
    if a.report:
        from investigation.pipeline import build_reports
        ev = ssh_bruteforce.parse_auth_log(a.auth_log, a.year) if a.auth_log else []
        incs, files = build_reports([x.to_dict() for x in alerts], a.report_dir, a.manifest if inputs else None, ev, a.enrich, a.min_priority, evidence_files=inputs)
        print(f"\nincident reports: {len(files)} -> {a.report_dir}/INDEX.md")
        for i in sorted(incs, key=lambda i: (i["priority"], i["start"])):
            print(f"  {i['id']}  {i['priority']}  {len(i['alerts'])} alert(s)  {i['verdict']}")
