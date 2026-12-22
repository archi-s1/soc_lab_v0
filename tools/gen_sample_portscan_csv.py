"""SYNTHETIC tshark-style CSV (epoch,src,dst,dport): a scan of 200 ports plus normal browsing traffic."""
import sys, random
from datetime import datetime, timezone
out = sys.argv[1] if len(sys.argv) > 1 else "data/sample_portscan.csv"
t0 = datetime(2026, 11, 11, 10, 9, 0, tzinfo=timezone.utc).timestamp()
random.seed(1); rows = []
for i in range(200):
    rows.append((t0 + i * 0.02, "192.168.56.10", "192.168.56.101", random.sample(range(1, 1025), 1)[0] if i % 2 else 1 + i))
for i in range(40):            # normal client: few ports, repeated
    rows.append((t0 + i * 2.5, "192.168.56.20", "192.168.56.101", random.choice([22, 80, 443])))
rows.sort()
with open(out, "w") as f:
    for r in rows: f.write(f"{r[0]:.6f},{r[1]},{r[2]},{r[3]}\n")
print("wrote", out)
