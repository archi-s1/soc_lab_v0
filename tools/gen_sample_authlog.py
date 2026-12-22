"""Writes a SYNTHETIC auth.log (benign test data) for testing before the VMs are ready."""
import sys
from datetime import datetime, timedelta
out = sys.argv[1] if len(sys.argv) > 1 else "data/sample_auth.log"
t = datetime(2026, 11, 11, 10, 0, 0); L = []
def add(dt, msg): L.append(f"{dt.strftime('%b %d %H:%M:%S')} victim sshd[{1000+len(L)}]: {msg}")
add(t, "Accepted password for admin from 192.168.56.20 port 50001 ssh2")
add(t + timedelta(minutes=2), "Failed password for devuser from 192.168.56.21 port 50002 ssh2")
add(t + timedelta(minutes=2, seconds=8), "Accepted password for devuser from 192.168.56.21 port 50003 ssh2")
a = t + timedelta(minutes=10)
for i in range(12):
    user = ["root", "admin", "devuser"][i % 3]
    pre = "invalid user " if user == "admin" else ""
    add(a + timedelta(seconds=2 * i), f"Failed password for {pre}{user} from 192.168.56.10 port {40000+i} ssh2")
add(a + timedelta(seconds=40), "Accepted password for devuser from 192.168.56.10 port 40100 ssh2")
open(out, "w").write("\n".join(L) + "\n"); print("wrote", out)
