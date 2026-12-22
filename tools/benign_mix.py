"""LAB-ONLY generator of BENIGN activity that tends to trigger false positives. Use it for the tuning experiments:
  1) training run (builds the richer baseline):  sudo tshark -i any -a duration:330 -w data/bm_train.pcap   +   python3 tools/benign_mix.py --tag train
  2) evaluation run (hold-out, measures FPs):    sudo tshark -i any -a duration:330 -w data/bm_eval.pcap    +   python3 tools/benign_mix.py --tag eval
Activities (all against YOUR OWN machine): a health-check poller (periodic, benign), large local file transfers, a user who mistypes
an SSH password 6 times, and a burst of ordinary web requests.  Start times/ends are written as ground-truth labels."""
import argparse, functools, http.server, json, os, shutil, subprocess, threading, time, urllib.request
from datetime import datetime, timezone

ap = argparse.ArgumentParser()
ap.add_argument("--tag", default="eval"); ap.add_argument("--user", default=os.environ.get("USER", "archi"))
ap.add_argument("--scale", type=float, default=1.0, help="time scale; 1.0 = about 4 minutes, use 0.05 for a dry run")
ap.add_argument("--bigmb", type=int, default=30); ap.add_argument("--no-ssh", action="store_true"); ap.add_argument("--no-internet", action="store_true")
ap.add_argument("--out"); a = ap.parse_args()
out = a.out or f"data/bm_{a.tag}_events.json"
now = lambda: datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
labels, lock = [], threading.Lock()
def label(lid, name, start, end):
    with lock: labels.append({"id": lid, "name": name, "category": "benign", "malicious": False, "start": start, "end": end})
def sleep(s): time.sleep(s * a.scale)

www = "/tmp/benign_www"; os.makedirs(www, exist_ok=True)
with open(os.path.join(www, "big.bin"), "wb") as fh: fh.write(os.urandom(1024 * 1024) * a.bigmb)
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *x): pass
def serve(port):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), functools.partial(Quiet, directory=www))
    threading.Thread(target=srv.serve_forever, daemon=True).start(); return srv
servers = [serve(8100), serve(8101)]

def health():
    s = now()
    for _ in range(12):
        try: urllib.request.urlopen("http://127.0.0.1:8100/health", timeout=3).read()
        except Exception: pass                                    # 404 from the empty server is fine
        sleep(15)
    label("bm-health", "health-check poller every 15s to 127.0.0.1:8100", s, now())
def transfer():
    sleep(25); s = now()
    for _ in range(3):
        urllib.request.urlopen("http://127.0.0.1:8101/big.bin", timeout=30).read(); sleep(3)
    label("bm-transfer", f"local download of a {a.bigmb} MB file x3", s, now())
def typos():
    sleep(70)
    if a.no_ssh or not shutil.which("sshpass"): print("skipping SSH typo step (no sshpass or --no-ssh)"); return
    s = now()
    for _ in range(6):
        subprocess.run(["sshpass", "-p", "not-my-password", "ssh", "-4", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                        "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=3", f"{a.user}@127.0.0.1", "true"], capture_output=True)
        sleep(2)
    label("bm-typos", "legitimate user mistypes the SSH password 6 times", s, now())
def browsing():
    sleep(130)
    if a.no_internet: print("skipping web browsing step (--no-internet)"); return
    s = now()
    for url in ["https://example.com", "https://example.org", "https://example.net", "https://www.iana.org", "https://www.wikipedia.org",
                "https://www.python.org", "https://www.ubuntu.com", "https://www.debian.org", "https://www.kernel.org", "https://www.gnu.org"]:
        try: urllib.request.urlopen(url, timeout=5).read(2000)
        except Exception: pass
        sleep(1)
    label("bm-browsing", "burst of 10 ordinary HTTPS requests", s, now())

start = now(); print("benign mix started", start)
ts = [threading.Thread(target=f) for f in (health, transfer, typos, browsing)]
[t.start() for t in ts]; [t.join() for t in ts]
sleep(10); end = now()
for sv in servers: sv.shutdown()
os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
with open(out, "w") as fh: json.dump({"window": [start, end], "labels": sorted(labels, key=lambda l: l["start"])}, fh, indent=2)
print("benign mix finished", end, "->", out)
