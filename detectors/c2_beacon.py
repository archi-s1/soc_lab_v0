"""Scenario 4: C2 beaconing detection from connection TIMING and SIZE behaviour (RITA-style, pure Python).
A channel = (source, destination, destination port). For every channel with enough new connections we score:
  timing regularity (40) | size consistency (15) | persistence (15) | destination rarity vs baseline (15)
  | low data volume (10) | uncommon port (5)  -> confidence score 0-100.
Beaconing requires periodicity, so an alert needs score >= ALERT_THRESHOLD AND timing_ratio >= TIMING_GATE.
Timing uses the median interval and median-absolute-deviation, so a single missed beat does not hide a beacon."""
import os, statistics, sys
from collections import defaultdict
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.alert import Alert, MITRE, save_alerts
from detectors.reverse_shell import COMMON_PORTS, load_packets, build_streams

ALERT_TYPE = "C2 Beaconing"
MIN_CONN = 8
ALERT_THRESHOLD = 60
TIMING_GATE = 0.5
MIN_INTERVAL = 0.5          # seconds; faster repeats are page-load style bursts, not beacons
WEIGHTS = {"timing": 40, "size": 15, "persistence": 15, "rarity": 15, "volume": 10, "port": 5}

def _robust_cv(vals):
    med = statistics.median(vals)
    if med <= 0: return float("inf")
    return 1.4826 * statistics.median(abs(v - med) for v in vals) / med

def _cv(vals):
    if len(set(vals)) == 1: return 0.0
    m = statistics.mean(vals)
    return statistics.pstdev(vals) / m if m > 0 else float("inf")

def analyze(streams, known_dests=None, allow_dst=(), min_conn=MIN_CONN):
    """Returns one scored record per channel that has >= min_conn connections (alert or not)."""
    chans = defaultdict(list)
    for s in streams:
        chans[(s["src"], s["dst"], s["dport"])].append(s)
    out = []
    for (src, dst, dport), ss in chans.items():
        if f"{dst}:{dport}" in allow_dst or len(ss) < min_conn:
            continue
        ss.sort(key=lambda s: s["start"])
        iv = [(b["start"] - a["start"]).total_seconds() for a, b in zip(ss, ss[1:])]
        med = statistics.median(iv)
        if med < MIN_INTERVAL:
            continue
        rcv = _robust_cv(iv)
        band = sum(1 for v in iv if 0.75 * med <= v <= 1.25 * med) / len(iv)
        timing = (max(0.0, 1 - rcv / 0.5) + band) / 2
        sizes = [s["out_bytes"] + s["in_bytes"] for s in ss]
        avg = statistics.mean(sizes)
        ratios = {"timing": timing, "size": max(0.0, 1 - _cv(sizes) / 0.5), "persistence": min(1.0, len(ss) / 20),
                  "rarity": 1.0 if (known_dests is not None and f"{dst}:{dport}" not in known_dests) else 0.0,
                  "volume": 1.0 if avg <= 2000 else 0.5 if avg <= 10000 else 0.0,
                  "port": 1.0 if dport not in COMMON_PORTS else 0.0}
        parts = {k: round(WEIGHTS[k] * r, 1) for k, r in ratios.items()}
        out.append({"src": src, "dst": dst, "dport": dport, "count": len(ss), "start": ss[0]["start"], "end": ss[-1]["start"],
                    "median_interval": round(med, 2), "variation_pct": round(rcv * 100), "in_band_pct": round(band * 100),
                    "timing_ratio": round(timing, 2), "avg_bytes": round(avg), "parts": parts,
                    "score": round(sum(parts.values())), "intervals": iv})
    return sorted(out, key=lambda c: -c["score"])

def detect(streams, known_dests=None, allow_dst=(), min_conn=MIN_CONN, threshold=ALERT_THRESHOLD, gate=TIMING_GATE):
    alerts = []
    for c in analyze(streams, known_dests, allow_dst, min_conn):
        if c["score"] < threshold or c["timing_ratio"] < gate:
            continue
        conf = "high" if c["score"] >= 80 else "medium"
        alerts.append(Alert(
            alert_type=ALERT_TYPE, severity="high" if conf == "high" else "medium", src=c["src"], dst=c["dst"],
            first_seen=c["start"].isoformat(), last_seen=c["end"].isoformat(),
            reason=f"{c['src']} opened {c['count']} connections to {c['dst']}:{c['dport']} about every "
                   f"{c['median_interval']:.0f}s (interval variation {c['variation_pct']}%), beacon confidence {c['score']}/100",
            evidence=[f"{k}: {v}/{WEIGHTS[k]} pts" for k, v in c["parts"].items()] +
                     [f"{c['in_band_pct']}% of intervals within +/-25% of the median; avg {c['avg_bytes']} bytes per connection"],
            iocs={"ip": [c["dst"]], "port": [c["dport"]]},
            mitre=[MITRE["c2_beacon"]] + ([MITRE["nonstd_port"]] if c["dport"] not in COMMON_PORTS else []),
            extra={"confidence": conf, "score": c["score"], "score_breakdown": c["parts"], "connections": c["count"],
                   "median_interval_sec": c["median_interval"], "interval_variation_pct": c["variation_pct"],
                   "timing_ratio": c["timing_ratio"], "avg_bytes_per_conn": c["avg_bytes"]}))
    return alerts

if __name__ == "__main__":
    import argparse, json
    ap = argparse.ArgumentParser()
    ap.add_argument("--capture", required=True); ap.add_argument("--baseline")
    ap.add_argument("--allow-dst", action="append", default=[], help="ip:port to ignore (repeatable)")
    ap.add_argument("--min-conn", type=int, default=MIN_CONN); ap.add_argument("--out", default="output/beacon_alerts.json")
    a = ap.parse_args()
    known = None
    if a.baseline:
        with open(a.baseline) as fh: known = set(json.load(fh).get("known_destinations", [])) or None
    streams = build_streams(load_packets(a.capture))
    table = analyze(streams, known, set(a.allow_dst), a.min_conn)
    print(f"{'channel':26} {'conns':>5} {'median s':>8} {'var%':>5} {'timing':>6} {'score':>5}")
    for c in table:
        print(f"{c['dst'] + ':' + str(c['dport']):26} {c['count']:>5} {c['median_interval']:>8} {c['variation_pct']:>5} {c['timing_ratio']:>6} {c['score']:>5}")
    al = detect(streams, known, set(a.allow_dst), a.min_conn); save_alerts(al, a.out)
    for x in al:
        print(f"[{x.severity.upper()}] {x.alert_id} {x.alert_type}: {x.reason}")
        for e in x.evidence: print("     -", e)
    print(f"{len(al)} alert(s) -> {a.out}")
