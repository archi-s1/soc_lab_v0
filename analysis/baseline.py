"""Phase 3: Network/system baseline + anomaly analysis (pure-Python statistics).
build   : learn normal behaviour (mean/std per metric per time window) from a NORMAL capture (+ optional auth.log)
compare : score a capture (+ auth.log) against the baseline with z-scores and emit 'Behavioral Anomaly' alerts."""
import csv, ipaddress, json, os, subprocess, sys, statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.alert import Alert, MITRE, save_alerts
from common.evidence import sha256_file
from detectors.ssh_bruteforce import parse_auth_log

METRICS = ["conn_count", "unique_dst_ports", "unique_dst_ips", "dest_freq",
           "external_conns", "dns_queries", "bytes", "auth_failures"]
MIN_STD = {m: 2.0 for m in METRICS}; MIN_STD["bytes"] = 2000.0   # stops tiny baselines producing huge z-scores
MIN_WINDOWS = 6
METRIC_MITRE = {"unique_dst_ports": "port_scan", "auth_failures": "ssh_bruteforce",
                "dns_queries": "dns_anomaly", "dest_freq": "c2_beacon", "external_conns": "c2_beacon"}
EPOCH0 = datetime(1970, 1, 1)

# ---------- loading ----------
# Text flow format (pipe separated): epoch|src|dst|dport|syn(0/1)|frame_len|dns_query
def _truthy(v): return v in ("1", "True", "true")

def _from_tshark(p):
    if len(p) < 10 or not p[1] or not p[2]:
        return None                                   # non-IPv4 packet
    syn = "1" if (_truthy(p[5]) and not _truthy(p[6])) else "0"
    dns = p[8] if (p[8] and not _truthy(p[9])) else ""
    return "|".join([p[0], p[1], p[2], p[3] or p[4] or "0", syn, p[7] or "0", dns])

def _tshark_lines(pcap):
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-E", "separator=|", "-E", "occurrence=f",
           "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport", "-e", "udp.dstport",
           "-e", "tcp.flags.syn", "-e", "tcp.flags.ack", "-e", "frame.len", "-e", "dns.qry.name", "-e", "dns.flags.response"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"tshark failed: {r.stderr.strip()}")
    return [x for x in (_from_tshark(l.split("|")) for l in r.stdout.splitlines()) if x]

def load_flows(path):
    if path.lower().endswith((".pcap", ".pcapng")):
        lines = _tshark_lines(path)
    else:
        with open(path) as fh: lines = fh.read().splitlines()
    flows = []
    for l in lines:
        p = l.split("|")
        try:
            if len(p) >= 11:                           # packet-text format (same as detectors/reverse_shell.py)
                flows.append({"t": float(p[0]), "src": p[2], "dst": p[4], "dport": int(p[5]),
                              "syn": p[6] == "1" and p[7] == "0", "len": int(p[10]), "dns": None})
                continue
            flows.append({"t": float(p[0]), "src": p[1], "dst": p[2], "dport": int(p[3]),
                          "syn": p[4] == "1", "len": int(p[5]), "dns": p[6] or None})
        except (ValueError, IndexError):
            continue
    return flows

def auth_fail_times(path, year=None):
    return [(e["time"] - EPOCH0).total_seconds() for e in parse_auth_log(path, year) if e["kind"] == "fail"]

# ---------- metrics ----------
def _is_global(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False

def compute_windows(flows, fail_times=(), window=10):
    if not flows:
        return []
    i0 = int(min(f["t"] for f in flows) // window); i1 = int(max(f["t"] for f in flows) // window)
    b = {i: {"syn": [], "bytes": 0, "dns": 0, "src": Counter(), "dst": Counter(), "auth": 0,
             "dsrc": Counter(), "ddst": Counter(), "dname": Counter(), "pair": Counter()} for i in range(i0, i1 + 1)}
    for f in flows:
        w = b[int(f["t"] // window)]
        w["bytes"] += f["len"]
        w["pair"][tuple(sorted((f["src"], f["dst"])))] += f["len"]
        if f["dns"]:
            w["dns"] += 1; w["dsrc"][f["src"]] += 1; w["ddst"][f["dst"]] += 1; w["dname"][f["dns"]] += 1
        if f["syn"]:
            w["syn"].append((f["src"], f["dst"], f["dport"])); w["src"][f["src"]] += 1; w["dst"][f["dst"]] += 1
    for t in fail_times:
        i = int(t // window)
        if i in b: b[i]["auth"] += 1
    def top(c1, c2):
        return (c1 or c2).most_common(1)[0][0] if (c1 or c2) else "unknown"
    out = []
    for i, w in b.items():
        syn = w["syn"]
        m = {"conn_count": len(syn), "unique_dst_ports": len({s[2] for s in syn}),
             "unique_dst_ips": len({s[1] for s in syn}),
             "dest_freq": max(Counter((s[1], s[2]) for s in syn).values(), default=0),
             "external_conns": sum(1 for s in syn if _is_global(s[1])),
             "dns_queries": w["dns"], "bytes": w["bytes"], "auth_failures": w["auth"]}
        start = datetime.fromtimestamp(i * window, timezone.utc).replace(tzinfo=None)
        out.append({"idx": i, "start": start, "end": datetime.fromtimestamp((i + 1) * window, timezone.utc).replace(tzinfo=None),
                    "metrics": m, "top_src": top(w["src"], w["dsrc"]), "top_dst": top(w["dst"], w["ddst"]),
                    "top_pairs": w["pair"].most_common(3),
                    "top_domain": (w["dname"].most_common(1) or [(None, 0)])[0][0]})
    return out

# ---------- baseline ----------
def build_baseline(windows, window, source="", known_dests=()):
    if len(windows) < MIN_WINDOWS:
        raise ValueError(f"baseline needs >= {MIN_WINDOWS} windows, got {len(windows)}: capture longer normal traffic")
    stats = {}
    for m in METRICS:
        vals = [w["metrics"][m] for w in windows]
        stats[m] = {"mean": round(statistics.mean(vals), 3), "std": round(statistics.pstdev(vals), 3), "max": max(vals)}
    return {"window": window, "n_windows": len(windows), "source": source,
            "created": datetime.now().isoformat(timespec="seconds"), "metrics": stats,
            "known_destinations": sorted(known_dests)}

def zscore(value, st, metric, min_std=None):
    floor = (min_std or {}).get(metric, MIN_STD[metric])
    return (value - st["mean"]) / max(st["std"], floor, 0.25 * abs(st["mean"]))

# ---------- anomaly detection ----------
def analyze(windows, baseline, z_threshold=3.0, min_metrics=1, high_signal=(), min_std=None):
    """A window is anomalous when >= min_metrics metrics exceed z_threshold, OR any `high_signal` metric does.
    min_std overrides the per-metric std floor (e.g. a lower floor makes rare events such as auth failures more sensitive)."""
    flagged = []
    for w in windows:
        dev = {}
        for m in METRICS:
            z = zscore(w["metrics"][m], baseline["metrics"][m], m, min_std)
            if z >= z_threshold:
                dev[m] = z
        if dev and (len(dev) >= min_metrics or any(m in high_signal for m in dev)):
            flagged.append((w, dev))
    episodes, cur = [], []
    for w, dev in flagged:                                   # merge consecutive anomalous windows
        if cur and w["idx"] - cur[-1][0]["idx"] > 1:
            episodes.append(cur); cur = []
        cur.append((w, dev))
    if cur: episodes.append(cur)
    alerts = []
    for ep in episodes:
        peak = {}
        for w, dev in ep:
            for m, z in dev.items():
                if m not in peak or z > peak[m]["z"]:
                    peak[m] = {"value": w["metrics"][m], "z": round(z, 1),
                               "baseline_mean": baseline["metrics"][m]["mean"], "baseline_std": baseline["metrics"][m]["std"]}
        n = len(peak)
        top = max(ep, key=lambda x: (x[0]["metrics"]["conn_count"], x[0]["metrics"]["dns_queries"]))[0]
        heavy = max(ep, key=lambda x: x[0]["metrics"]["bytes"])[0]
        pair = heavy["top_pairs"][0] if heavy["top_pairs"] else None
        src, dst = top["top_src"], top["top_dst"]
        if src == "unknown" and pair:                         # no SYN/DNS in the window: attribute by bytes
            src, dst = pair[0]
        hosts = sorted(({src, dst} | (set(pair[0]) if pair else set())) - {"unknown"})
        mitre, seen = [], set()
        for m in peak:
            k = METRIC_MITRE.get(m)
            if k and MITRE[k]["id"] not in seen:
                seen.add(MITRE[k]["id"]); mitre.append(MITRE[k])
        worst = sorted(peak.items(), key=lambda kv: -kv[1]["z"])[:4]
        ev = [f"{m}: peak {v['value']} vs baseline mean {v['baseline_mean']} +/- {v['baseline_std']}" for m, v in worst]
        if pair: ev.append(f"busiest host pair by bytes: {pair[0][0]} <-> {pair[0][1]} ({pair[1]} bytes)")
        alerts.append(Alert(
            alert_type="Behavioral Anomaly", severity="high" if n >= 3 else "medium" if n == 2 else "low",
            src=src, dst=dst,
            first_seen=ep[0][0]["start"].isoformat(), last_seen=ep[-1][0]["end"].isoformat(),
            reason=f"{n} metric(s) above baseline (z>={z_threshold}) over {len(ep)} window(s): " +
                   ", ".join(f"{m}={v['value']} (normal {v['baseline_mean']}, z={v['z']})" for m, v in worst),
            evidence=ev,
            iocs=dict({"ip": [h for h in hosts]}, **({"domains": [top["top_domain"]]} if "dns_queries" in peak and top["top_domain"] else {})),
            mitre=mitre, extra={"window_sec": baseline["window"], "metrics": peak, "windows": len(ep), "hosts": hosts}))
    return alerts

# Which kinds of rule alerts can plausibly account for a deviating metric (dns_queries: no DNS rule exists yet)
EXPLAINERS = {
    "conn_count": ("Port Scan", "SSH Brute Force", "C2 Beaconing", "Reverse Shell"),
    "unique_dst_ports": ("Port Scan",), "unique_dst_ips": ("Port Scan",),
    "dest_freq": ("SSH Brute Force", "C2 Beaconing"), "external_conns": ("C2 Beaconing", "Reverse Shell"),
    "bytes": ("Port Scan", "SSH Brute Force", "C2 Beaconing", "Reverse Shell"),
    "auth_failures": ("SSH Brute Force",), "dns_queries": (),
}

def explain(anomalies, rule_alerts, slack=10):
    """Link each anomaly to rule alerts that overlap it in time, involve the same hosts, AND are of a type that can explain the metric.
    Metrics nobody explains stay visible as threat-hunting leads (e.g. a DNS burst with no DNS rule)."""
    from datetime import timedelta
    for a in anomalies:
        s = datetime.fromisoformat(a.first_seen) - timedelta(seconds=slack)
        e = datetime.fromisoformat(a.last_seen) + timedelta(seconds=slack)
        hosts = set(a.extra.get("hosts", []))
        def involves(r):                                      # the rule alert must concern the same hosts as the anomaly
            return not hosts or bool(hosts & ({r.src, r.dst} | set(r.iocs.get("ip", []))))
        overlapping = [r for r in rule_alerts if involves(r)
                       and datetime.fromisoformat(r.first_seen) <= e and datetime.fromisoformat(r.last_seen) >= s]
        per_metric = {m: [r.alert_id for r in overlapping if r.alert_type.startswith(EXPLAINERS.get(m, ()))]
                      for m in a.extra["metrics"]}
        unexplained = [m for m, ids in per_metric.items() if not ids]
        a.extra["metric_explanations"] = per_metric
        a.extra["explained_by"] = sorted({i for ids in per_metric.values() for i in ids})
        a.extra["unexplained_metrics"] = unexplained
        a.extra["status"] = ("UNEXPLAINED - threat-hunting lead" if len(unexplained) == len(per_metric) else
                             "explained by rule-based detection" if not unexplained else
                             "PARTIALLY explained - unexplained: " + ", ".join(unexplained))
    return anomalies

def comparison_table(windows, baseline):
    rows = []
    for m in METRICS:
        st = baseline["metrics"][m]
        peak = max(w["metrics"][m] for w in windows)
        rows.append({"metric": m, "baseline_mean": st["mean"], "baseline_std": st["std"],
                     "attack_peak": peak, "peak_z": round(zscore(peak, st, m), 1)})
    return rows

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["build", "compare"])
    ap.add_argument("--capture", required=True, help=".pcap/.pcapng or pipe-delimited flow text")
    ap.add_argument("--auth-log"); ap.add_argument("--year", type=int)
    ap.add_argument("--window", type=int, default=10); ap.add_argument("--z", type=float, default=3.0)
    ap.add_argument("--baseline", default="output/baseline.json")
    a = ap.parse_args()
    flows = load_flows(a.capture)
    fails = auth_fail_times(a.auth_log, a.year) if a.auth_log else []
    if a.mode == "build":
        wins = compute_windows(flows, fails, a.window)
        known = {f"{f['dst']}:{f['dport']}" for f in flows if f["syn"]}
        base = build_baseline(wins, a.window, a.capture, known)
        with open(a.baseline, "w") as fh: json.dump(base, fh, indent=2)
        print(f"baseline from {base['n_windows']} windows of {a.window}s -> {a.baseline}\nsha256: {sha256_file(a.baseline)}")
        for m, s in base["metrics"].items():
            print(f"  {m:18} mean={s['mean']:<10} std={s['std']:<10} max={s['max']}")
    else:
        with open(a.baseline) as fh: base = json.load(fh)
        wins = compute_windows(flows, fails, base["window"])
        alerts = analyze(wins, base, a.z)
        save_alerts(alerts, "output/anomaly_alerts.json")
        with open("output/baseline_vs_attack.json", "w") as fh: json.dump(comparison_table(wins, base), fh, indent=2)
        print(f"{'metric':18} {'base mean':>10} {'base std':>9} {'peak':>10} {'peak z':>8}")
        for r in comparison_table(wins, base):
            print(f"{r['metric']:18} {r['baseline_mean']:>10} {r['baseline_std']:>9} {r['attack_peak']:>10} {r['peak_z']:>8}")
        for x in alerts:
            print(f"[{x.severity.upper()}] {x.alert_id} {x.first_seen} {x.reason}")
        print(f"{len(alerts)} anomaly alert(s) -> output/anomaly_alerts.json")
