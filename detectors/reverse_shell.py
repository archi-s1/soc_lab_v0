"""Scenario 3: Reverse-shell / post-exploitation detection (defensive visibility, lab only).
Two telemetry sources are scored together:
  NETWORK (pcap via tshark): an outbound TCP session to an unusual port that stays open and carries
                             small interactive packets in both directions.
  HOST (ss snapshots)      : a shell (bash/sh/...) or netcat-style tool that owns an established socket.
A risk score (0-100) is built from indicators; alert when score >= ALERT_THRESHOLD."""
import ipaddress, os, re, subprocess, sys
from collections import defaultdict
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from common.alert import Alert, MITRE, save_alerts

COMMON_PORTS = {21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 8080, 8443}
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "fish"}
NET_TOOLS = {"nc", "ncat", "netcat", "socat", "nc.openbsd", "nc.traditional"}
ALERT_THRESHOLD = 60
EPHEMERAL_MIN = 32768          # Linux default ephemeral range starts here (client-side ports)
ALERT_TYPE = "Reverse Shell / Suspicious Outbound Session"

def _dt(epoch): return datetime.fromtimestamp(float(epoch), timezone.utc).replace(tzinfo=None)
def _b(v): return "1" if v in ("1", "True", "true") else "0"
def _is_global(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False

# ---------------- loading ----------------
# packet text format: epoch|stream|src|sport|dst|dport|syn|ack|fin|rst|payload_len
def _from_tshark(p):
    if len(p) < 11 or not p[1] or not p[2] or not p[4]:
        return None
    return "|".join([p[0], p[1], p[2], p[3], p[4], p[5], _b(p[6]), _b(p[7]), _b(p[8]), _b(p[9]), p[10] or "0"])

def load_packets(path):
    if path.lower().endswith((".pcap", ".pcapng")):
        cmd = ["tshark", "-r", path, "-Y", "tcp", "-T", "fields", "-E", "separator=|", "-E", "occurrence=f",
               "-e", "frame.time_epoch", "-e", "tcp.stream", "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst",
               "-e", "tcp.dstport", "-e", "tcp.flags.syn", "-e", "tcp.flags.ack", "-e", "tcp.flags.fin",
               "-e", "tcp.flags.reset", "-e", "tcp.len"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"tshark failed: {r.stderr.strip()}")
        lines = [x for x in (_from_tshark(l.split("|")) for l in r.stdout.splitlines()) if x]
    else:
        with open(path) as fh: lines = fh.read().splitlines()
    pk = []
    for l in lines:
        p = l.split("|")
        try:
            pk.append({"t": float(p[0]), "stream": p[1], "src": p[2], "sport": int(p[3]), "dst": p[4], "dport": int(p[5]),
                       "syn": p[6] == "1", "ack": p[7] == "1", "fin": p[8] == "1", "rst": p[9] == "1", "plen": int(p[10])})
        except (ValueError, IndexError):
            continue
    return pk

def build_streams(packets):
    by = defaultdict(list)
    for p in packets:
        by[p["stream"]].append(p)
    streams = []
    for sid, pk in by.items():
        pk.sort(key=lambda x: x["t"])
        syn = next((p for p in pk if p["syn"] and not p["ack"]), None)
        if not syn:
            continue                                   # connection began before capture: no initiator known
        ini, resp = (syn["src"], syn["sport"]), (syn["dst"], syn["dport"])
        est = any(p["syn"] and p["ack"] and (p["src"], p["sport"]) == resp for p in pk)
        out = [p for p in pk if (p["src"], p["sport"]) == ini and p["plen"] > 0]
        inn = [p for p in pk if (p["src"], p["sport"]) == resp and p["plen"] > 0]
        allp = out + inn
        streams.append({"src": ini[0], "sport": ini[1], "dst": resp[0], "dport": resp[1], "established": est,
                        "start": _dt(pk[0]["t"]), "end": _dt(pk[-1]["t"]), "duration": pk[-1]["t"] - pk[0]["t"],
                        "out_pkts": len(out), "in_pkts": len(inn), "out_bytes": sum(p["plen"] for p in out),
                        "in_bytes": sum(p["plen"] for p in inn),
                        "avg_payload": (sum(p["plen"] for p in allp) / len(allp)) if allp else 0.0})
    return streams

RE_SS = re.compile(r'^\S+\s+\S+\s+(?P<l>\S+):(?P<lp>\d+)\s+(?P<p>\S+):(?P<pp>\d+)(?:\s+users:\(\("(?P<proc>[^"]+)",pid=(?P<pid>\d+))?')
def _ip(s): return re.sub(r'%\w+$', '', s.strip("[]").replace("::ffff:", ""))

def parse_ss_line(line):
    m = RE_SS.match(line.strip())
    if not m:
        return None
    return {"local_ip": _ip(m["l"]), "local_port": int(m["lp"]), "peer_ip": _ip(m["p"]), "peer_port": int(m["pp"]),
            "proc": m["proc"] or "", "pid": m["pid"] or ""}

def load_hostlog(path):
    """epoch|local_ip|local_port|peer_ip|peer_port|proc|pid  (written by tools/collect_connections.py)"""
    ev = []
    with open(path) as fh:
        for l in fh:
            p = l.rstrip("\n").split("|")
            try:
                ev.append({"time": _dt(p[0]), "local_ip": p[1], "local_port": int(p[2]), "peer_ip": p[3],
                           "peer_port": int(p[4]), "proc": p[5], "pid": p[6]})
            except (ValueError, IndexError):
                continue
    return ev

# ---------------- scoring ----------------
def score(c, known_dests, allow_ports):
    s, ind = 0, []
    if c["dport"] not in COMMON_PORTS and c["dport"] not in allow_ports:
        s += 30; ind.append(f"uncommon destination port {c['dport']} (+30)")
    if known_dests is not None and f"{c['dst']}:{c['dport']}" not in known_dests:
        s += 20; ind.append("destination never seen in baseline (+20)")
    if _is_global(c["dst"]):
        s += 10; ind.append("destination is an external address (+10)")
    if c["net"]:
        if c["duration"] >= 5 and c["out_pkts"] > 0 and c["in_pkts"] > 0:
            s += 20; ind.append(f"session open {c['duration']:.0f}s with data in both directions (+20)")
        n = c["out_pkts"] + c["in_pkts"]
        if n >= 6 and c["out_pkts"] > 0 and c["in_pkts"] > 0 and c["avg_payload"] <= 150:
            s += 15; ind.append(f"interactive pattern: {n} small packets, avg payload {c['avg_payload']:.0f}B (+15)")
    h = c.get("host")
    if h:
        if h["proc"] in SHELLS:
            s += 40; ind.append(f"shell process '{h['proc']}' (pid {h['pid']}) owns the socket (+40)")
        elif h["proc"] in NET_TOOLS:
            s += 25; ind.append(f"network tool '{h['proc']}' (pid {h['pid']}) owns the socket (+25)")
    return min(s, 100), ind

def detect(streams, hostevents=(), known_dests=None, allow_ports=(), threshold=ALERT_THRESHOLD):
    """known_dests: set of 'ip:port' seen in the baseline (None = baseline unavailable)."""
    cands = {}
    for st in streams:
        if st["established"]:
            cands[(st["src"], st["sport"], st["dst"], st["dport"])] = dict(st, net=True, host=None)
    for h in sorted(hostevents, key=lambda x: x["time"]):
        if not (h["local_port"] >= EPHEMERAL_MIN and h["peer_port"] < EPHEMERAL_MIN):
            continue                                   # server-side socket of a connection, not an outbound one
        key = (h["local_ip"], h["local_port"], h["peer_ip"], h["peer_port"])
        info = {"proc": h["proc"], "pid": h["pid"], "first_seen": h["time"].isoformat()}
        if key in cands:
            cands[key]["host"] = info
        elif h["proc"] in SHELLS or h["proc"] in NET_TOOLS:
            cands[key] = {"src": key[0], "sport": key[1], "dst": key[2], "dport": key[3], "net": False, "host": info,
                          "start": h["time"], "end": h["time"], "duration": 0, "out_pkts": 0, "in_pkts": 0,
                          "out_bytes": 0, "in_bytes": 0, "avg_payload": 0}
    alerts = []
    for c in cands.values():
        s, ind = score(c, known_dests, allow_ports)
        if s < threshold:
            continue
        h = c["host"]; src_txt = "network+host" if (c["net"] and h) else "network" if c["net"] else "host"
        mitre = [MITRE["reverse_shell"]] + ([MITRE["nonstd_port"]] if c["dport"] not in COMMON_PORTS else [])
        alerts.append(Alert(
            alert_type=ALERT_TYPE, severity="critical" if s >= 90 else "high" if s >= 70 else "medium",
            src=c["src"], dst=c["dst"], first_seen=c["start"].isoformat(), last_seen=c["end"].isoformat(),
            reason=f"risk score {s}/100 ({src_txt} evidence): {c['src']}:{c['sport']} -> {c['dst']}:{c['dport']}"
                   + (f" via {h['proc']}" if h else ""),
            evidence=ind + ([f"{c['out_bytes']}B sent / {c['in_bytes']}B received over {c['duration']:.0f}s"] if c["net"] else []),
            iocs={"ip": [c["dst"]], "port": [c["dport"]], **({"process": [h["proc"]], "pid": [h["pid"]]} if h else {})},
            mitre=mitre,
            extra={"risk_score": s, "indicators": ind, "evidence_sources": src_txt, "client_port": c["sport"],
                   "duration_sec": round(c["duration"], 1), "out_bytes": c["out_bytes"], "in_bytes": c["in_bytes"],
                   "process": h["proc"] if h else None, "host_first_seen": h["first_seen"] if h else None}))
    return alerts

if __name__ == "__main__":
    import argparse, json
    ap = argparse.ArgumentParser()
    ap.add_argument("--capture", required=True); ap.add_argument("--hostlog")
    ap.add_argument("--baseline"); ap.add_argument("--allow-port", type=int, action="append", default=[])
    ap.add_argument("--out", default="output/revshell_alerts.json")
    a = ap.parse_args()
    known = None
    if a.baseline:
        with open(a.baseline) as fh: known = set(json.load(fh).get("known_destinations", [])) or None
    host = load_hostlog(a.hostlog) if a.hostlog else []
    al = detect(build_streams(load_packets(a.capture)), host, known, set(a.allow_port))
    save_alerts(al, a.out)
    for x in al:
        print(f"[{x.severity.upper()}] {x.alert_id} {x.alert_type}: {x.reason}")
        for i in x.extra["indicators"]: print("     -", i)
    print(f"{len(al)} alert(s) -> {a.out}")
