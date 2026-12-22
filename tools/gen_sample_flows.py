"""SYNTHETIC flow files (pipe format) + matching auth logs for testing Phase 3 without a capture.
usage: gen_sample_flows.py normal|attack <flows_out> <authlog_out> [seed]"""
import sys, random
from datetime import datetime, timezone
mode, fo, ao = sys.argv[1], sys.argv[2], sys.argv[3]
random.seed(int(sys.argv[4]) if len(sys.argv) > 4 else 1)
T0 = datetime(2026, 11, 11, 10, 0, 0, tzinfo=timezone.utc).timestamp()
rows, auth = [], []
def pkt(t, src, dst, dport, syn=0, ln=100, dns=""): rows.append(f"{t:.6f}|{src}|{dst}|{dport}|{syn}|{ln}|{dns}")
for w in range(18):                                    # 18 windows of 10s of ordinary activity
    for _ in range(random.randint(3, 8)):
        t = T0 + w * 10 + random.random() * 10
        pkt(t, "192.168.56.101", random.choice(["93.184.216.34", "142.250.1.1"]), 443, 1, random.randint(60, 1500))
        pkt(t + .01, "192.168.56.101", "93.184.216.34", 443, 0, random.randint(500, 1500))
    for _ in range(random.randint(1, 3)):
        pkt(T0 + w * 10 + random.random() * 10, "192.168.56.101", "8.8.8.8", 53, 0, 80, "example.com")
if mode == "attack":
    for i in range(300):                               # port scan in window 6
        pkt(T0 + 60 + i * 0.01, "192.168.56.10", "192.168.56.101", 1 + i, 1, 58)
    for i in range(12):                                # ssh brute force windows 9-10
        t = T0 + 95 + i * 1.5
        pkt(t, "192.168.56.10", "192.168.56.101", 22, 1, 74)
        auth.append(f"{datetime.fromtimestamp(t + .3, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')}.000000+00:00 victim sshd[9]: Failed password for root from 192.168.56.10 port {40000+i} ssh2")
rows.sort(); open(fo, "w").write("\n".join(rows) + "\n"); open(ao, "w").write("\n".join(auth) + ("\n" if auth else ""))
print("wrote", fo, ao)
