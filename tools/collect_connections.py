"""Host telemetry collector: snapshots established TCP connections with their owning process (ss -tnp)
and logs each NEW connection once.  Run in its own terminal during a test, stop with Ctrl+C or --duration.
Output lines: epoch|local_ip|local_port|peer_ip|peer_port|process|pid"""
import argparse, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors.reverse_shell import parse_ss_line

ap = argparse.ArgumentParser()
ap.add_argument("--out", default="data/hostconn.log"); ap.add_argument("--duration", type=int, default=0)
ap.add_argument("--interval", type=float, default=0.5)
a = ap.parse_args()
seen, end = set(), (time.time() + a.duration) if a.duration else None
print(f"collecting -> {a.out} (Ctrl+C to stop)")
with open(a.out, "w", buffering=1) as f:
    try:
        while end is None or time.time() < end:
            out = subprocess.run(["ss", "-H", "-t", "-n", "-p", "state", "established"], capture_output=True, text=True).stdout
            now = time.time()
            for line in out.splitlines():
                e = parse_ss_line(line)
                if not e: continue
                key = (e["local_ip"], e["local_port"], e["peer_ip"], e["peer_port"], e["pid"])
                if key not in seen:
                    seen.add(key)
                    f.write(f"{now:.6f}|{e['local_ip']}|{e['local_port']}|{e['peer_ip']}|{e['peer_port']}|{e['proc']}|{e['pid']}\n")
            time.sleep(a.interval)
    except KeyboardInterrupt:
        pass
print("stopped,", len(seen), "connections logged")
