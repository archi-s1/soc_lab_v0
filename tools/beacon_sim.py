"""LAB-ONLY beacon simulator, used to generate test traffic for the C2-beaconing detector.
It only sends short HTTP GET check-ins to a server YOU run on loopback/private addresses (it refuses anything else).
  server : mkdir -p /tmp/c2lab && python3 -m http.server 8000 --bind 127.0.0.1 --directory /tmp/c2lab
  periodic beacon : python3 tools/beacon_sim.py --interval 10 --jitter 0.2 --count 20
  human-like (negative test): python3 tools/beacon_sim.py --mode random --interval 10 --count 20"""
import argparse, ipaddress, random, socket, time, urllib.parse, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://127.0.0.1:8000/checkin")
ap.add_argument("--interval", type=float, default=10); ap.add_argument("--jitter", type=float, default=0.0, help="0.2 = +/-20%%")
ap.add_argument("--count", type=int, default=20); ap.add_argument("--mode", choices=["periodic", "random"], default="periodic")
a = ap.parse_args()
host = urllib.parse.urlparse(a.url).hostname
ip = ipaddress.ip_address(socket.gethostbyname(host))
if not (ip.is_loopback or ip.is_private):
    raise SystemExit(f"refusing {ip}: this simulator only talks to loopback/private lab addresses")
rnd = random.Random()
for i in range(a.count):
    q = "id=lab01" + ("&x=" + "a" * rnd.randint(1, 400) if a.mode == "random" else "")   # random mode varies request size
    try:
        urllib.request.urlopen(f"{a.url}?{q}", timeout=3).read()
        status = "ok"
    except Exception as e:                      # 404 from the empty lab server is expected and fine
        status = type(e).__name__
    print(f"{time.strftime('%H:%M:%S')} beacon {i + 1}/{a.count} -> {a.url} [{status}]", flush=True)
    if i < a.count - 1:
        time.sleep(rnd.expovariate(1 / a.interval) if a.mode == "random" else a.interval * (1 + rnd.uniform(-a.jitter, a.jitter)))
