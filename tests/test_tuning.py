import sys, os, json, random, subprocess, tempfile, unittest
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tuning import evaluate as ev
from common.rules import load_rules, flatten
from analysis import baseline as bl
from detectors import c2_beacon as c2, reverse_shell as rs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T0 = datetime(2026, 11, 21, 10, 0, 0, tzinfo=timezone.utc).timestamp()
def iso(sec): return datetime.fromtimestamp(T0 + sec, timezone.utc).replace(tzinfo=None).isoformat(timespec="seconds")
def _j(path):
    with open(path) as fh: return json.load(fh)
def _w(path, text):
    with open(path, "w") as fh: fh.write(text)

class Builder:
    def __init__(self): self.P, self.sid, self.A = [], 0, []
    def session(self, t, src, sport, dst, dport, n=2, plen=300, step=.05):
        self.sid += 1; i = self.sid; t = T0 + t
        self.P.append(f"{t}|{i}|{src}|{sport}|{dst}|{dport}|1|0|0|0|0"); self.P.append(f"{t+.001}|{i}|{dst}|{dport}|{src}|{sport}|1|1|0|0|0")
        for k in range(n): self._data(t, k, i, src, sport, dst, dport, step, plen)
    def _data(self, t, k, i, src, sport, dst, dport, step, plen):
        a = (src, sport, dst, dport) if k % 2 == 0 else (dst, dport, src, sport)
        self.P.append(f"{t+.01+k*step}|{i}|{a[0]}|{a[1]}|{a[2]}|{a[3]}|0|1|0|0|{plen}")
    def syn(self, t, src, dst, dport):
        self.sid += 1; self.P.append(f"{T0+t}|{self.sid}|{src}|50000|{dst}|{dport}|1|0|0|0|0")
    def fail(self, t, ip, user="archi"): self.A.append(f"{iso(t)}.000000+00:00 h sshd[1]: Failed password for {user} from {ip} port 4000 ssh2")
    def ok(self, t, ip, user="archi"): self.A.append(f"{iso(t)}.000000+00:00 h sshd[1]: Accepted password for {user} from {ip} port 4001 ssh2")
    def write(self, d, name):
        _w(os.path.join(d, name + ".txt"), "\n".join(sorted(self.P, key=lambda l: float(l.split("|")[0]))) + "\n"); _w(os.path.join(d, name + ".log"), "\n".join(self.A) + "\n")

def add_random_polling(b, seed):
    r = random.Random(seed); t = 0
    for i in range(20):
        b.session(t, "10.0.0.5", 44000 + i, "10.0.0.1", 8003, n=2, plen=100 + r.randint(0, 1000)); t += r.expovariate(1 / 10)

def random_gap_free_seed():
    """a random-interval channel whose score passes 60 but whose timing is not periodic (the beacon false-positive case)"""
    d = tempfile.mkdtemp()
    for seed in range(3000):
        b = Builder(); add_random_polling(b, seed); b.write(d, "probe")
        c = c2.analyze(rs.build_streams(rs.load_packets(os.path.join(d, "probe.txt"))), set())
        if c and c[0]["score"] >= 60 and c[0]["timing_ratio"] < .5: return seed
    raise AssertionError("no seed")

def build(d):
    n = Builder()                                              # ---- normal (baseline training) ----
    for w in range(24): n.session(w * 10 + 1, "10.0.0.5", 41000 + w, "10.0.0.1", 22, n=2, plen=400)
    n.write(d, "normal")
    a = Builder()                                              # ---- attack scenario ----
    for i in range(300): a.syn(i * .005, "10.0.0.9", "10.0.0.1", i + 1)
    for i in range(10): a.fail(40 + i * 3, "10.0.0.9")
    a.ok(75, "10.0.0.9")
    for i in range(20): a.session(100 + i * 10, "10.0.0.1", 42000 + i, "10.0.0.9", 8000, n=2, plen=300)
    a.write(d, "attack")
    b = Builder()                                              # ---- benign scenario ----
    for i in range(12): b.session(i * 15, "10.0.0.5", 43000 + i, "10.0.0.1", 8100, n=2, plen=300)          # health check
    add_random_polling(b, random_gap_free_seed())
    for i in range(6): b.fail(60 + i * 3, "10.0.0.77")                                                      # mistyped password x6
    b.session(300, "10.0.0.5", 45000, "10.0.0.1", 8101, n=300, plen=60000, step=.01)                       # large transfer
    for w in range(30, 34): b.session(w * 10 + 1, "10.0.0.5", 46000 + w, "10.0.0.1", 22, n=2, plen=400)    # filler so the baseline windows exist
    b.write(d, "benign")
    base_flows = bl.load_flows(os.path.join(d, "normal.txt")); fails = []
    base = bl.build_baseline(bl.compute_windows(base_flows, fails, 10), 10, "normal", {f"{f['dst']}:{f['dport']}" for f in base_flows if f["syn"]})
    _w(os.path.join(d, "baseline.json"), json.dumps(base))
    ds = {"baseline": os.path.join(d, "baseline.json"), "scenarios": [
        {"name": "attack", "capture": os.path.join(d, "attack.txt"), "auth_log": os.path.join(d, "attack.log"), "year": 2026,
         "window": [iso(-5), iso(420)], "labels": [
            {"id": "a-scan", "name": "scan", "category": "port_scan", "malicious": True, "start": iso(0), "end": iso(2)},
            {"id": "a-ssh", "name": "ssh", "category": "ssh_bruteforce", "malicious": True, "start": iso(40), "end": iso(76)},
            {"id": "a-beacon", "name": "beacon", "category": "c2_beacon", "malicious": True, "port": 8000, "start": iso(100), "end": iso(300)}]},
        {"name": "benign", "capture": os.path.join(d, "benign.txt"), "auth_log": os.path.join(d, "benign.log"), "year": 2026,
         "window": [iso(-5), iso(400)], "labels": [
            {"id": "b-health", "name": "health check", "category": "benign", "malicious": False, "port": 8100, "start": iso(0), "end": iso(190)},
            {"id": "b-random", "name": "random polling", "category": "benign", "malicious": False, "port": 8003, "start": iso(0), "end": iso(300)},
            {"id": "b-typos", "name": "user typos", "category": "benign", "malicious": False, "start": iso(58), "end": iso(80)},
            {"id": "b-transfer", "name": "large transfer", "category": "benign", "malicious": False, "start": iso(298), "end": iso(306)}]}]}
    return ds

V1 = {"name": "v1", "ssh": {"threshold": 5}, "anomaly": {"z": 3.0, "min_metrics": 1}, "beacon": {"gate": 0.0, "allow_dst": []}}
V2 = {"name": "v2", "ssh": {"threshold": 8}, "anomaly": {"z": 4.0, "min_metrics": 2, "high_signal": ["unique_dst_ports", "auth_failures"]},
      "beacon": {"gate": 0.5, "allow_dst": ["10.0.0.1:8100"]}}
def rules(d):
    r1, r2 = load_rules(), load_rules()
    for r, v in ((r1, V1), (r2, V2)):
        for k, x in v.items():
            if isinstance(x, dict): r[k].update(x)
            else: r[k] = x
    return r1, r2

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp(); ev._CACHE.clear(); cls.ds = build(cls.d); cls.r1, cls.r2 = rules(cls.d)
        cls.a, cls.b = ev.evaluate(cls.ds, cls.r1), ev.evaluate(cls.ds, cls.r2)
    def test_v1_all_attacks_detected(self):
        self.assertEqual(self.a["overall"]["missed"], 0); self.assertEqual(self.a["overall"]["labels"], 3)
    def test_v1_has_false_positives_from_each_benign_cause(self):
        causes = {f["cause"] for f in self.a["fp_details"]}
        self.assertIn("large transfer", {f["cause"] for f in self.a["fp_details"] if f["family"] == "anomaly"})
        self.assertTrue({"user typos", "random polling", "health check", "large transfer"} <= causes, causes)
        fam = self.a["families"]; self.assertGreaterEqual(fam["ssh_bruteforce"]["fp"], 1); self.assertGreaterEqual(fam["c2_beacon"]["fp"], 2)
        self.assertGreaterEqual(fam["anomaly"]["fp"], 1)
    def test_v2_removes_false_positives_without_losing_detections(self):
        self.assertEqual(self.b["overall"]["fp"], 0, self.b["fp_details"]); self.assertEqual(self.b["overall"]["missed"], 0)
        self.assertEqual(self.b["overall"]["recall"], 1.0); self.assertEqual(self.b["overall"]["precision"], 1.0)
    def test_alert_reduction_and_precision_gain(self):
        self.assertLess(self.b["overall"]["alerts"], self.a["overall"]["alerts"])
        self.assertLess(self.a["overall"]["precision"], self.b["overall"]["precision"])
        self.assertIn("->", ev.comparison(self.a, self.b))
    def test_metrics_are_consistent(self):
        for r in (self.a, self.b):
            o = r["overall"]; self.assertEqual(o["alerts"], o["tp"] + o["fp"]); self.assertEqual(o["alerts"], sum(f["alerts"] for f in r["families"].values()))
            self.assertAlmostEqual(o["fp_rate"] + o["precision"], 1.0, places=2)
        self.assertGreater(self.a["benign_seconds"], 0)
    def test_port_label_separates_beacon_channels(self):
        sc = self.ds["scenarios"][0]; al = ev.run_scenario(sc, self.r2, _j(self.ds["baseline"]))
        wrong = [dict(l, port=9999) if l["id"] == "a-beacon" else l for l in sc["labels"]]
        rows, missed = ev.match(dict(sc, labels=wrong), al); self.assertIn("a-beacon", [m["label"] for m in missed])
    def test_missed_detection_reported(self):
        sc = dict(self.ds["scenarios"][0]); sc["labels"] = sc["labels"] + [{"id": "ghost", "name": "ghost", "category": "reverse_shell", "malicious": True, "start": iso(10), "end": iso(20)}]
        al = ev.run_scenario(sc, self.r2, _j(self.ds["baseline"])); rows, missed = ev.match(sc, al)
        self.assertEqual([m["label"] for m in missed], ["ghost"])
    def test_time_slack(self):
        sc = {"labels": [{"id": "x", "name": "x", "category": "port_scan", "malicious": True, "start": iso(100), "end": iso(101)}]}
        class A_: pass
        from detectors.ssh_bruteforce import Alert
        near = Alert(alert_type="Port Scan", severity="high", src="a", dst="b", first_seen=iso(110), last_seen=iso(111), reason="r")
        far = Alert(alert_type="Port Scan", severity="high", src="a", dst="b", first_seen=iso(200), last_seen=iso(201), reason="r")
        self.assertTrue(ev.match(sc, [near])[0][0]["tp"]); self.assertFalse(ev.match(sc, [far])[0][0]["tp"])
    def test_sweep_shows_threshold_tradeoff(self):
        key, fam, rows = ev.sweep(self.ds, self.r1, "ssh.threshold=5,8,12")
        by = {r["value"]: r for r in rows}
        self.assertEqual(fam, "ssh_bruteforce"); self.assertGreater(by[5]["fp"], by[8]["fp"]); self.assertEqual(by[8]["missed"], 0); self.assertEqual(by[12]["missed"], 1)
    def test_rule_diff_and_missing_baseline_is_loud(self):
        self.assertIn("ssh.threshold", ev.rule_diff(self.r1, self.r2))
        with self.assertRaises(SystemExit): ev.evaluate(self.ds, dict(self.r1, baseline="/nonexistent/b.json"))
    def test_cli_report_end_to_end(self):
        d = self.d; _w(os.path.join(d, "ds.json"), json.dumps(self.ds)); _w(os.path.join(d, "r1.json"), json.dumps(self.r1)); _w(os.path.join(d, "r2.json"), json.dumps(self.r2))
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tuning/evaluate.py"), "--dataset", "ds.json", "--rules", "r1.json", "r2.json",
                            "--report", "rep/TUNING.md", "--json", "res.json"], cwd=d, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(d, "rep/TUNING.md")) as fh: md = fh.read()
        for s in ("## 1. Dataset", "Before vs after", "What changed and why", "user typos", "ssh.threshold", "**beacon.gate**"): self.assertIn(s, md)

if __name__ == "__main__": unittest.main()
