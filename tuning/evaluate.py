"""Phase 7: detection tuning harness.
Runs the detectors with a rule configuration over LABELLED scenarios and measures alerts, true/false positives,
missed detections, precision, recall, false-positive rate and alert reduction.

An alert is a TRUE POSITIVE when its time span (+/- SLACK seconds) overlaps a malicious label of the same family
(an anomaly alert is a true positive when it overlaps ANY malicious label: it corroborates the attack).
Every other alert is a FALSE POSITIVE; the benign label it overlaps (if any) is reported as its cause.
A malicious label that no alert of its expected family overlaps is a MISSED detection (false negative).

  python3 tuning/evaluate.py --dataset tuning/dataset.json --rules tuning/rules_v1.json tuning/rules_v2.json --report reports/TUNING.md
  python3 tuning/evaluate.py --dataset tuning/dataset.json --rules tuning/rules_v1.json --sweep ssh.threshold=3,5,6,8,10,12"""
import argparse, copy, json, os, sys
from datetime import datetime, timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.rules import load_rules, flatten
from detectors import ssh_bruteforce as ssh, port_scan as scan, reverse_shell as rs, c2_beacon as c2
from analysis import baseline as bl

FAMILIES = ["ssh_bruteforce", "port_scan", "reverse_shell", "c2_beacon", "anomaly"]
PREFIX = {"ssh": "ssh_bruteforce", "scan": "port_scan", "revshell": "reverse_shell", "beacon": "c2_beacon", "anomaly": "anomaly"}
SLACK = 15
EPOCH0 = datetime(1970, 1, 1)
_CACHE = {}

def _t(s): return datetime.fromisoformat(s)

def family(alert_type):
    for k, f in (("SSH Brute Force", "ssh_bruteforce"), ("Port Scan", "port_scan"), ("Reverse Shell", "reverse_shell"),
                 ("C2 Beaconing", "c2_beacon"), ("Behavioral Anomaly", "anomaly")):
        if alert_type.startswith(k): return f
    return None

def expected_family(label):
    return label.get("expected") or {"dns_burst": "anomaly"}.get(label["category"], label["category"])

def load_dataset(path):
    with open(path) as fh: ds = json.load(fh)
    for sc in ds["scenarios"]:
        if sc.get("labels_file"):
            with open(sc["labels_file"]) as fh: lf = json.load(fh)
            sc.setdefault("window", lf.get("window")); sc["labels"] = sc.get("labels", []) + lf.get("labels", [])
    return ds

def _load(sc):
    """Parse a scenario's evidence once; cached so threshold sweeps stay fast."""
    key = sc["name"]
    if key in _CACHE: return _CACHE[key]
    w = sc.get("window"); lo, hi = (_t(w[0]), _t(w[1])) if w else (None, None)
    inw = lambda t: (lo is None or t >= lo) and (hi is None or t <= hi)
    d = {"events": [], "packets": [], "flows": [], "host": []}
    if sc.get("auth_log"):
        d["events"] = [e for e in ssh.parse_auth_log(sc["auth_log"], sc.get("year")) if inw(e["time"])]
    if sc.get("capture"):
        d["packets"] = [p for p in rs.load_packets(sc["capture"]) if inw(rs._dt(p["t"]))]
        d["flows"] = [f for f in bl.load_flows(sc["capture"]) if inw(rs._dt(f["t"]))]
    if sc.get("hostlog"):
        d["host"] = [h for h in rs.load_hostlog(sc["hostlog"]) if inw(h["time"])]
    d["streams"] = rs.build_streams(d["packets"])
    d["scan_rows"] = [{"time": rs._dt(p["t"]), "src": p["src"], "dst": p["dst"], "dport": p["dport"]}
                      for p in d["packets"] if p["syn"] and not p["ack"]]
    span = (hi - lo).total_seconds() if lo and hi else (max(f["t"] for f in d["flows"]) - min(f["t"] for f in d["flows"]) if d["flows"] else 0)
    d["span"] = span
    _CACHE[key] = d
    return d

def run_scenario(sc, rules, base):
    d = _load(sc); alerts = []
    r = rules["ssh"]; alerts += ssh.detect(d["events"], r["threshold"], r["window"], r["success_horizon"])
    known = set(base.get("known_destinations", [])) if base and base.get("known_destinations") else None
    r = rules["scan"]; alerts += scan.detect(d["scan_rows"], r["port_threshold"], r["window"], set(r["allowlist"]))
    r = rules["revshell"]; alerts += rs.detect(d["streams"], d["host"], known, set(r["allow_ports"]), r["threshold"])
    r = rules["beacon"]; alerts += c2.detect(d["streams"], known, set(r["allow_dst"]), r["min_conn"], r["threshold"], r["gate"])
    if base and d["flows"]:
        r = rules["anomaly"]; fails = [(e["time"] - EPOCH0).total_seconds() for e in d["events"] if e["kind"] == "fail"]
        wins = bl.compute_windows(d["flows"], fails, base["window"])
        alerts += bl.analyze(wins, base, r["z"], r["min_metrics"], set(r["high_signal"]), r["min_std"])
    return alerts

def _benign_seconds(sc, span):
    iv = sorted((_t(l["start"]), _t(l["end"])) for l in sc.get("labels", []) if l.get("malicious"))
    merged = []
    for s, e in iv:
        if merged and s <= merged[-1][1]: merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else: merged.append((s, e))
    return max(0.0, span - sum((e - s).total_seconds() for s, e in merged))

def match(sc, alerts, slack=SLACK):
    labels = sc.get("labels", []); mal = [l for l in labels if l.get("malicious")]; ben = [l for l in labels if not l.get("malicious")]
    detected, rows = set(), []
    for a in alerts:
        fam = family(a.alert_type)
        if fam is None: continue
        s, e = _t(a.first_seen) - timedelta(seconds=slack), _t(a.last_seen) + timedelta(seconds=slack)
        hit = None
        for l in mal:
            if fam != "anomaly" and fam != expected_family(l): continue
            if l.get("port") and fam == "c2_beacon" and l["port"] not in a.iocs.get("port", []): continue
            if _t(l["start"]) <= e and _t(l["end"]) >= s:
                hit = l
                if fam == expected_family(l): detected.add((l["id"], fam))
        cause = None
        if not hit:
            b = [l for l in ben if _t(l["start"]) <= e and _t(l["end"]) >= s and (not l.get("port") or fam != "c2_beacon" or l["port"] in a.iocs.get("port", []))]
            b.sort(key=lambda l: (0 if (fam == "c2_beacon" and l.get("port")) else 1, (_t(l["end"]) - _t(l["start"])).total_seconds()))   # blame the most specific benign activity
            cause = b[0]["name"] if b else "unlabelled activity"
        rows.append({"family": fam, "alert_id": a.alert_id, "type": a.alert_type, "severity": a.severity, "first_seen": a.first_seen,
                     "reason": a.reason, "tp": hit is not None, "label": hit["id"] if hit else None, "cause": cause})
    missed = [{"label": l["id"], "family": expected_family(l), "name": l.get("name", l["id"])} for l in mal
              if (l["id"], expected_family(l)) not in detected]
    return rows, missed

def _ratio(a, b): return round(a / b, 3) if b else None

def evaluate(dataset, rules, slack=SLACK):
    base = None
    path = rules.get("baseline") or dataset.get("baseline")
    if path:
        if not os.path.exists(path):
            sys.exit(f"baseline '{path}' (rule set '{rules.get('name')}') does not exist - build it first (see README / phase 7 steps)")
        with open(path) as fh: base = json.load(fh)
    fam = {f: {"alerts": 0, "tp": 0, "fp": 0, "labels": 0, "missed": 0} for f in FAMILIES}
    fps, fns, per_sc, benign_s = [], [], {}, 0.0
    for sc in dataset["scenarios"]:
        alerts = run_scenario(sc, rules, base)
        rows, missed = match(sc, alerts, slack)
        for r in rows:
            f = fam[r["family"]]; f["alerts"] += 1; f["tp" if r["tp"] else "fp"] += 1
            if not r["tp"]: fps.append(dict(r, scenario=sc["name"]))
        for l in sc.get("labels", []):
            if l.get("malicious"): fam[expected_family(l)]["labels"] += 1
        for m in missed: fam[m["family"]]["missed"] += 1; fns.append(dict(m, scenario=sc["name"]))
        bs = _benign_seconds(sc, _load(sc)["span"]); benign_s += bs
        per_sc[sc["name"]] = {"alerts": len(rows), "fp": sum(1 for r in rows if not r["tp"]), "missed": len(missed), "benign_seconds": round(bs)}
    def fin(x):
        x = dict(x); x["precision"] = _ratio(x["tp"], x["alerts"]); x["recall"] = _ratio(x["labels"] - x["missed"], x["labels"])
        x["fp_rate"] = _ratio(x["fp"], x["alerts"]); x["fp_per_benign_hour"] = round(x["fp"] / (benign_s / 3600), 2) if benign_s else None
        return x
    overall = {k: sum(v[k] for v in fam.values()) for k in ("alerts", "tp", "fp", "labels", "missed")}
    return {"name": rules.get("name", "rules"), "families": {k: fin(v) for k, v in fam.items()}, "overall": fin(overall),
            "scenarios": per_sc, "fp_details": fps, "fn_details": fns, "benign_seconds": round(benign_s)}

def pct(x): return "n/a" if x is None else f"{x * 100:.0f}%"
def table(res):
    head = "| Detection | Alerts | TP | FP | Missed | Precision | Recall | FP rate | FP / benign hour |\n|---|---|---|---|---|---|---|---|---|\n"
    rows = [(k, v) for k, v in res["families"].items() if v["alerts"] or v["labels"]] + [("**ALL**", res["overall"])]
    return head + "\n".join(f"| {k} | {v['alerts']} | {v['tp']} | {v['fp']} | {v['missed']} | {pct(v['precision'])} | {pct(v['recall'])} | {pct(v['fp_rate'])} | {v['fp_per_benign_hour']} |" for k, v in rows)

def comparison(a, b):
    head = "| Detection | Alerts before -> after | Alert reduction | FP before -> after | FP reduction | Precision before -> after | Recall before -> after |\n|---|---|---|---|---|---|---|\n"
    rows = []
    for k in FAMILIES + ["overall"]:
        x = a["overall"] if k == "overall" else a["families"][k]; y = b["overall"] if k == "overall" else b["families"][k]
        if not (x["alerts"] or y["alerts"] or x["labels"]): continue
        red = lambda p, q: "n/a" if not p else f"{(p - q) / p * 100:.0f}%"
        rows.append(f"| {'**ALL**' if k == 'overall' else k} | {x['alerts']} -> {y['alerts']} | {red(x['alerts'], y['alerts'])} | {x['fp']} -> {y['fp']} | "
                    f"{red(x['fp'], y['fp'])} | {pct(x['precision'])} -> {pct(y['precision'])} | {pct(x['recall'])} -> {pct(y['recall'])} |")
    return head + "\n".join(rows)

def fp_table(res):
    if not res["fp_details"]: return "_No false positives._"
    cnt = {}
    for f in res["fp_details"]: cnt[(f["scenario"], f["family"], f["cause"])] = cnt.get((f["scenario"], f["family"], f["cause"]), 0) + 1
    return "| Scenario | Detection | Benign activity that triggered it | False positives |\n|---|---|---|---|\n" + \
           "\n".join(f"| {s} | {f} | {c} | {n} |" for (s, f, c), n in sorted(cnt.items()))

def rule_diff(r1, r2):
    f1, f2 = flatten(r1), flatten(r2); keys = sorted(set(f1) | set(f2))
    rows = [f"| `{k}` | {f1.get(k)} | {f2.get(k)} |" for k in keys if f1.get(k) != f2.get(k) and k != "name"]
    return "| Parameter | Before | After |\n|---|---|---|\n" + "\n".join(rows) if rows else "_No parameter changes._"

RATIONALE = {
    "ssh.threshold": "A legitimate user who mistypes a password a handful of times should not raise a brute-force alert; automated guessing produces many more failures. Trade-off: very slow or low-volume guessing needs a longer window.",
    "beacon.gate": "Beaconing means regular timing. Without the periodicity gate, random-but-sustained traffic collects enough context points (new destination, small packets, uncommon port) to alert. Trade-off: a beacon with very high jitter can fall below the gate.",
    "beacon.allow_dst": "Known-good automation (monitoring, health checks) is inventoried and excluded. Trade-off: an attacker who abuses an allow-listed destination is invisible, so the list must be reviewed regularly.",
    "anomaly.z": "A higher z-score cut-off removes marginal deviations of ordinary traffic.",
    "anomaly.min_metrics": "Requiring two deviating metrics removes single-metric noise (a large download only raises 'bytes'). Trade-off: a pure data-volume event is no longer flagged by the anomaly layer.",
    "anomaly.high_signal": "Some metrics are meaningful on their own (many distinct ports, authentication failures) and still alert alone.",
    "anomaly.min_std.auth_failures": "A lower variance floor makes the baseline sensitive to a few authentication failures, which the first version missed during real brute force.",
    "anomaly.min_std.dns_queries": "DNS volume is naturally bursty (one page load = many lookups). A higher variance floor means ordinary browsing no longer alerts, while a very large burst still does on its own.",
    "baseline": "A baseline built from richer normal traffic (browsing, transfers, polling) stops ordinary activity from looking anomalous. Trade-off: attack traffic that resembles that activity is learned as normal, so the baseline must be built from verified-clean data.",
}

def render_report(results, rules_list, dataset):
    L = ["# Detection rule tuning report", "",
         "Method: every rule set is run over the same labelled scenarios. Alerts overlapping a malicious label of the same detection are true positives, "
         f"all others are false positives; malicious labels without a matching alert are missed detections. Time tolerance: {SLACK}s.", "",
         "## 1. Dataset", "", "| Scenario | Malicious labels | Benign labels | Benign seconds analysed |", "|---|---|---|---|"]
    for sc in dataset["scenarios"]:
        lab = sc.get("labels", []); L.append(f"| {sc['name']} | {sum(1 for l in lab if l.get('malicious'))} | {sum(1 for l in lab if not l.get('malicious'))} | {results[0]['scenarios'][sc['name']]['benign_seconds']} |")
    L += ["", f"Total benign time analysed: {results[0]['benign_seconds']} s", ""]
    for i, (res, rules) in enumerate(zip(results, rules_list)):
        L += [f"## {i + 2}. Results - {res['name']}", "", table(res), "", "False positives by cause:", "", fp_table(res), ""]
        if res["fn_details"]:
            L += ["Missed detections:", "", "| Scenario | Label | Detection |", "|---|---|---|"] + [f"| {m['scenario']} | {m['name']} | {m['family']} |" for m in res["fn_details"]] + [""]
    if len(results) >= 2:
        n = len(results) + 2
        L += [f"## {n}. Before vs after ({results[0]['name']} -> {results[-1]['name']})", "", comparison(results[0], results[-1]), "",
              f"## {n + 1}. What changed and why", "", rule_diff(rules_list[0], rules_list[-1]), "", "Rationale and trade-offs:", ""]
        changed = {k for k in set(flatten(rules_list[0])) | set(flatten(rules_list[-1])) if flatten(rules_list[0]).get(k) != flatten(rules_list[-1]).get(k)}
        for key, text in RATIONALE.items():
            if key in changed or any(c.startswith(key + ".") for c in changed): L.append(f"- **{key}** - {text}")
    return "\n".join(L) + "\n"

def _set(d, dotted, value):
    keys = dotted.split("."); cur = d
    for k in keys[:-1]: cur = cur.setdefault(k, {})
    cur[keys[-1]] = value

def sweep(dataset, rules, spec):
    key, vals = spec.split("="); fam = PREFIX[key.split(".")[0]]; out = []
    for v in vals.split(","):
        r = copy.deepcopy(rules); val = json.loads(v); _set(r, key, val)
        res = evaluate(dataset, r); f = res["families"][fam]
        out.append({"value": val, "alerts": f["alerts"], "tp": f["tp"], "fp": f["fp"], "missed": f["missed"], "precision": f["precision"], "recall": f["recall"]})
    return key, fam, out

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default="tuning/dataset.json"); ap.add_argument("--rules", nargs="+", default=[None])
    ap.add_argument("--report"); ap.add_argument("--sweep"); ap.add_argument("--json", default="output/tuning_results.json")
    a = ap.parse_args()
    ds = load_dataset(a.dataset); rules_list = [load_rules(p) for p in a.rules]
    if a.sweep:
        key, fam, rows = sweep(ds, rules_list[0], a.sweep)
        print(f"sweep of {key} ({fam}) on rules '{rules_list[0]['name']}'\n{'value':>8} {'alerts':>6} {'TP':>4} {'FP':>4} {'missed':>6} {'precision':>9} {'recall':>7}")
        for r in rows: print(f"{r['value']:>8} {r['alerts']:>6} {r['tp']:>4} {r['fp']:>4} {r['missed']:>6} {pct(r['precision']):>9} {pct(r['recall']):>7}")
        sys.exit(0)
    results = [evaluate(ds, r) for r in rules_list]
    for res in results: print(f"\n=== {res['name']} ({res['benign_seconds']}s benign) ===\n{table(res)}")
    if len(results) >= 2: print(f"\n=== before vs after ===\n{comparison(results[0], results[-1])}")
    os.makedirs(os.path.dirname(a.json) or ".", exist_ok=True)
    with open(a.json, "w") as fh: json.dump(results, fh, indent=2)
    if a.report:
        os.makedirs(os.path.dirname(a.report) or ".", exist_ok=True)
        with open(a.report, "w") as fh: fh.write(render_report(results, rules_list, ds))
        print(f"\nreport -> {a.report}")
