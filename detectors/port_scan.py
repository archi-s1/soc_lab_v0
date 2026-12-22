"""Scenario 2: Port-scan / reconnaissance detection from packet captures.
Input : a .pcap/.pcapng (read via tshark) OR a CSV exported by tshark (epoch,src,dst,dport).
Logic : one source sending TCP SYNs (no ACK) to >= PORT_THRESHOLD distinct ports of one target
        inside WINDOW seconds. Reply packets are ignored because only SYN-without-ACK is counted."""
import csv, os, subprocess, sys
from collections import defaultdict, Counter
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.alert import Alert, MITRE, save_alerts

TSHARK_FILTER = "tcp.flags.syn==1 && tcp.flags.ack==0"

def _row(epoch, src, dst, dport):
    t = datetime.fromtimestamp(float(epoch), timezone.utc).replace(tzinfo=None)  # naive UTC, matches auth.log parsing
    return {"time": t, "src": src, "dst": dst, "dport": int(dport)}

def parse_csv(path):
    rows = []
    with open(path, newline="") as f:
        for r in csv.reader(f):
            try:
                rows.append(_row(r[0], r[1], r[2], r[3]))
            except (ValueError, IndexError):
                continue          # header / malformed line
    return rows

def parse_pcap(path):
    cmd = ["tshark", "-r", path, "-Y", TSHARK_FILTER, "-T", "fields",
           "-e", "frame.time_epoch", "-e", "ip.src", "-e", "ip.dst", "-e", "tcp.dstport",
           "-E", "separator=,"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"tshark failed: {out.stderr.strip()}")
    rows = []
    for line in out.stdout.splitlines():
        p = line.split(",")
        if len(p) == 4 and all(p):
            rows.append(_row(*p))
    return rows

def parse_flow_text(path):
    """Pipe-delimited flow file (epoch|src|dst|dport|syn|len|dns) shared with analysis/baseline.py."""
    rows = []
    with open(path) as fh:
        for line in fh:
            p = line.rstrip("\n").split("|")
            try:
                if len(p) >= 11:                       # packet-text format: epoch|stream|src|sport|dst|dport|syn|ack|fin|rst|plen
                    if p[6] == "1" and p[7] == "0":
                        rows.append(_row(p[0], p[2], p[4], p[5]))
                elif p[4] == "1":                      # flow-text format: epoch|src|dst|dport|syn|len|dns
                    rows.append(_row(p[0], p[1], p[2], p[3]))
            except (ValueError, IndexError):
                continue
    return rows

def load(path):
    low = path.lower()
    if low.endswith(".csv"): return parse_csv(path)
    if low.endswith((".pcap", ".pcapng")): return parse_pcap(path)
    return parse_flow_text(path)

def detect(rows, port_threshold=15, window=10, allowlist=()):
    groups = defaultdict(list)
    for r in rows:
        groups[(r["src"], r["dst"])].append(r)
    alerts = []
    for (src, dst), evs in groups.items():
        if src in allowlist:
            continue
        evs.sort(key=lambda e: e["time"])
        cnt, lo, burst = Counter(), 0, set()
        for hi, e in enumerate(evs):
            cnt[e["dport"]] += 1
            while (e["time"] - evs[lo]["time"]).total_seconds() > window:
                cnt[evs[lo]["dport"]] -= 1
                if cnt[evs[lo]["dport"]] == 0:
                    del cnt[evs[lo]["dport"]]
                lo += 1
            # only an event that adds a NEW port to the window extends the scan; a later repeat SYN to an already
            # probed port (e.g. the first SSH attempt right after the scan) is not part of the scan
            if len(cnt) >= port_threshold and cnt[e["dport"]] == 1:
                burst.update(range(lo, hi + 1))
        episodes, cur = [], []
        for i in sorted(burst):
            if cur and (evs[i]["time"] - cur[-1]["time"]).total_seconds() > window:
                episodes.append(cur); cur = []
            cur.append(evs[i])
        if cur:
            episodes.append(cur)
        for ep in episodes:
            ports = sorted({e["dport"] for e in ep})
            dur = max((ep[-1]["time"] - ep[0]["time"]).total_seconds(), 0.001)
            seq = sum(1 for a, b in zip(ep, ep[1:]) if b["dport"] == a["dport"] + 1) / max(len(ep) - 1, 1)
            alerts.append(Alert(
                alert_type="Port Scan", severity="high" if len(ports) >= 100 else "medium",
                src=src, dst=dst, first_seen=ep[0]["time"].isoformat(), last_seen=ep[-1]["time"].isoformat(),
                reason=f"{src} sent SYNs to {len(ports)} distinct ports on {dst} in {dur:.1f}s "
                       f"(threshold {port_threshold} ports/{window}s)",
                evidence=[f"{e['time'].isoformat()} {src} -> {dst}:{e['dport']} SYN" for e in ep[:5]],
                iocs={"ip": [src], "targeted_ports_sample": ports[:20]},
                mitre=[MITRE["port_scan"]],
                extra={"distinct_ports": len(ports), "syn_packets": len(ep),
                       "ports_per_sec": round(len(ports) / dur, 1), "sequential_ratio": round(seq, 2),
                       "scan_style": "sequential" if seq > 0.8 else "randomized"}))
    return alerts

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("capture", help=".pcap/.pcapng or tshark CSV")
    ap.add_argument("--threshold", type=int, default=15); ap.add_argument("--window", type=int, default=10)
    ap.add_argument("--out", default="output/portscan_alerts.json")
    a = ap.parse_args()
    al = detect(load(a.capture), a.threshold, a.window)
    save_alerts(al, a.out)
    for x in al:
        print(f"[{x.severity.upper()}] {x.alert_id} {x.alert_type}: {x.reason}")
    print(f"{len(al)} alert(s) -> {a.out}")
