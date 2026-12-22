import sys, os, json, subprocess, tempfile, unittest, hashlib
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from investigation import incidents, timeline, iocs, enrich, report
from investigation.pipeline import build_reports
from analysis import baseline as bl
from detectors.ssh_bruteforce import Alert

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T0 = datetime(2026, 11, 16, 20, 39, 0)
def _r(path, mode="r"):
    with open(path, mode) as fh: return fh.read()
def _w(path, text):
    with open(path, "w") as fh: fh.write(text)
def iso(sec): return (T0 + timedelta(seconds=sec)).isoformat()
def A(i, typ, sev, src, dst, s, e, extra=None, io=None, mitre=None):
    return {"alert_id": i, "alert_type": typ, "severity": sev, "src": src, "dst": dst, "first_seen": iso(s), "last_seen": iso(e),
            "reason": f"{typ} reason", "evidence": ["raw line | with pipe"], "iocs": io or {"ip": [src]},
            "mitre": mitre or [{"id": "T1110.001", "name": "Brute Force", "tactic": "Credential Access"}], "extra": extra or {}}
def chain():
    ssh = A("ALR-1", "SSH Brute Force followed by Successful Login", "critical", "10.0.0.9", "victim", 0, 28,
            {"attempts": 10, "attempts_per_min": 21, "targeted_accounts": ["archi"], "compromised_account": "archi", "login_time": iso(40)},
            {"ip": ["10.0.0.9"], "usernames": ["archi"]})
    sh = A("ALR-2", "Reverse Shell / Suspicious Outbound Session", "critical", "10.0.0.5", "10.0.0.9", 87, 125,
           {"risk_score": 100, "process": "bash", "client_port": 40096, "duration_sec": 38, "out_bytes": 100, "in_bytes": 300, "host_first_seen": iso(86)},
           {"ip": ["10.0.0.9"], "port": [4444], "process": ["bash"], "pid": ["8910"]}, [{"id": "T1059.004", "name": "Unix Shell", "tactic": "Execution"}])
    bc = A("ALR-3", "C2 Beaconing", "high", "10.0.0.5", "10.0.0.9", 150, 340,
           {"confidence": "high", "score": 96, "median_interval_sec": 10.0, "connections": 20}, {"ip": ["10.0.0.9"], "port": [8000]},
           [{"id": "T1071", "name": "App Layer Protocol", "tactic": "Command and Control"}])
    sc = A("ALR-4", "Port Scan", "high", "10.0.0.9", "victim", -60, -59, {"distinct_ports": 1000, "ports_per_sec": 5000}, None,
           [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"}])
    mx = A("ALR-5", "Multi-Stage Attack: Full Kill Chain", "critical", "10.0.0.9", "victim", -60, 340, {"linked_alerts": ["ALR-4", "ALR-1", "ALR-2", "ALR-3"]})
    return [ssh, sh, bc, sc, mx]

class T(unittest.TestCase):
    def test_chain_is_one_p1_incident(self):
        inc = incidents.group(chain()); self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0]["priority"], "P1"); self.assertTrue(inc[0]["compromise"]); self.assertEqual(inc[0]["id"], "INC-20261116-01")
        self.assertEqual(inc[0]["confidence"], "medium")
    def test_far_apart_alerts_are_separate_incidents(self):
        a = A("A1", "SSH Brute Force", "high", "10.0.0.9", "v", 0, 20); b = A("A2", "SSH Brute Force", "high", "10.0.0.9", "v", 5000, 5020)
        self.assertEqual(len(incidents.group([a, b], gap=900)), 2); self.assertEqual(len(incidents.group([a, b], gap=9000)), 1)
    def test_different_ips_not_merged(self):
        a = A("A1", "SSH Brute Force", "high", "10.0.0.9", "v", 0, 20); b = A("A2", "SSH Brute Force", "high", "10.0.0.77", "v", 5, 25)
        self.assertEqual(len(incidents.group([a, b])), 2)
    def test_priority_rules(self):
        P = lambda al: incidents.group([al])[0]["priority"]
        self.assertEqual(P(A("x", "SSH Brute Force", "high", "1.1.1.1", "v", 0, 5)), "P2")
        self.assertEqual(P(A("x", "Port Scan", "medium", "1.1.1.1", "v", 0, 5)), "P3")
        self.assertEqual(P(A("x", "Behavioral Anomaly", "high", "1.1.1.1", "v", 0, 5)), "P4")
        self.assertEqual(P(A("x", "C2 Beaconing", "high", "1.1.1.1", "v", 0, 5, {"confidence": "high"})), "P1")
        self.assertEqual(P(A("x", "C2 Beaconing", "medium", "1.1.1.1", "v", 0, 5, {"confidence": "medium"})), "P3")
    def test_anomaly_joins_or_stays_separate(self):
        sc = A("S", "Port Scan", "high", "10.0.0.9", "v", 0, 1)
        joined = A("N1", "Behavioral Anomaly", "high", "172.1.1.1", "v", 0, 10, {"explained_by": ["S"]}, {"ip": ["172.1.1.1"]})
        lone = A("N2", "Behavioral Anomaly", "low", "172.2.2.2", "v", 0, 10, {"explained_by": []}, {"ip": ["172.2.2.2"]})
        inc = incidents.group([sc, joined, lone]); self.assertEqual(len(inc), 2)
        self.assertEqual(sorted(i["priority"] for i in inc), ["P2", "P4"])
    def test_timeline_and_stages(self):
        inc = incidents.group(chain())[0]
        ev = [{"kind": "ok", "time": T0 + timedelta(seconds=41), "user": "archi", "ip": "10.0.0.9", "host": "h", "port": "1", "line_no": 1, "raw": ""}]
        tl = timeline.build_timeline(inc, ev); times = [t["time"] for t in tl]
        self.assertEqual(times, sorted(times)); texts = " ".join(t["event"] for t in tl)
        self.assertIn("SUCCESSFUL login as 'archi'", texts); self.assertIn("accepted login", texts); self.assertIn("bash", texts)
        st = timeline.stage_table(inc); self.assertEqual(st[0]["tactic"], "Discovery"); self.assertEqual(len({s["technique"] for s in st}), len(st))
        self.assertEqual(next(r for r in st if r["technique"].startswith("T1071"))["first_seen"], iso(150))   # not the correlation alert's time
        self.assertNotIn("Correlation", {t["tactic"] for t in tl})
    def test_iocs(self):
        inc = incidents.group(chain())[0]
        rows = iocs.extract(inc, {"data/x.pcap": "ab" * 32}); by = {(r["type"], r["value"]): r for r in rows}
        self.assertIn("COMPROMISED", by[("account", "archi")]["role"]); self.assertEqual(by[("port", "4444")]["type"], "port")
        self.assertFalse(by[("ip", "10.0.0.9")]["shareable"]); self.assertIn(("sha256", "ab" * 32), by)
        self.assertEqual(iocs.scope("127.0.0.1"), "loopback"); self.assertEqual(iocs.scope("8.8.8.8"), "global")
    def test_enrichment_privacy_cache_and_errors(self):
        calls = []
        def fetch(url, headers):
            calls.append(url)
            if "abuseipdb" in url: return {"data": {"abuseConfidenceScore": 7, "totalReports": 2, "countryCode": "US", "isp": "X"}}
            if "boom" in url: raise OSError("net down")
            return {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 80}}}}
        rows = [{"type": "ip", "value": "127.0.0.1", "scope": "loopback"}, {"type": "ip", "value": "8.8.8.8", "scope": "global"},
                {"type": "domain", "value": "ok.example", "scope": "global"}, {"type": "domain", "value": "boom.example", "scope": "global"},
                {"type": "port", "value": "22", "scope": "n/a"}]
        cp = os.path.join(tempfile.mkdtemp(), "c.json"); slept = []
        enrich.enrich(rows, cp, fetch, "k", "k", sleep=slept.append)
        self.assertIn("skipped", rows[0]["enrichment"]); self.assertIn("abuse confidence 7%", rows[1]["enrichment"])
        self.assertIn("80 harmless", rows[2]["enrichment"]); self.assertIn("lookup failed: OSError", rows[3]["enrichment"]); self.assertEqual(slept, [16])
        self.assertFalse(any("127.0.0.1" in c for c in calls))                 # lab addresses never leave the machine
        n = len(calls); rows2 = [dict(rows[1])]; enrich.enrich(rows2, cp, fetch, "k", "k"); self.assertEqual(len(calls), n); self.assertIn("(cached)", rows2[0]["enrichment"])
        r3 = [{"type": "ip", "value": "9.9.9.9", "scope": "global"}]; enrich.enrich(r3, os.path.join(tempfile.mkdtemp(), "c.json"), fetch, None, None)
        self.assertIn("no ABUSEIPDB_KEY", r3[0]["enrichment"])
    def test_report_sections_and_pipe_escape(self):
        inc = incidents.group(chain())[0]; md = report.render(inc, {"data/x": "OK"}, {"data/x": "a" * 64}, generated="t")
        for h in ["## 1. Summary", "## 4. Reconstructed timeline", "## 5. Attack stages", "## 6. Indicators", "## 9. Recommended response", "## 10. Evidence integrity"]:
            self.assertIn(h, md)
        self.assertIn("reverse shell", md.lower()); self.assertIn("raw line \\| with pipe", md); self.assertIn("Reset the password", md)
    def test_build_reports_files_hashes_and_priority_filter(self):
        d = tempfile.mkdtemp(); extra = A("Z", "Behavioral Anomaly", "low", "172.9.9.9", "v", 9000, 9010, {"explained_by": [], "unexplained_metrics": ["dns_queries"]}, {"ip": ["172.9.9.9"]})
        incs, files = build_reports(chain() + [extra], d, None, generated="t"); self.assertEqual(len(incs), 2)
        self.assertTrue(os.path.exists(os.path.join(d, "INDEX.md")))
        for line in _r(os.path.join(d, "SHA256SUMS")).splitlines():
            h, n = line.split("  "); self.assertEqual(h, hashlib.sha256(_r(os.path.join(d, n), "rb")).hexdigest())
        d2 = tempfile.mkdtemp(); incs2, _ = build_reports(chain() + [extra], d2, None, min_priority="P1"); self.assertEqual(len(incs2), 1)
    def test_explain_is_metric_aware(self):
        flows = [{"t": 1e9 + w * 10 + 1, "src": "10.0.0.5", "dst": "10.0.0.1", "dport": 53, "syn": False, "len": 80, "dns": "a.com"} for w in range(12)]
        base = bl.build_baseline(bl.compute_windows(flows, [], 10), 10)
        burst = flows + [{"t": 1e9 + 125 + i * .1, "src": "10.0.0.5", "dst": "10.0.0.1", "dport": 53, "syn": False, "len": 80, "dns": "x.example"} for i in range(60)]
        an = bl.analyze(bl.compute_windows(burst, [], 10), base)
        beacon = Alert(alert_type="C2 Beaconing", severity="high", src="10.0.0.5", dst="10.0.0.9", first_seen=an[0].first_seen, last_seen=an[0].last_seen, reason="r")
        self.assertIn("UNEXPLAINED", bl.explain(an, [beacon])[0].extra["status"])         # a beacon cannot explain a DNS burst

    def test_end_to_end_chain_to_report(self):
        t0 = datetime(2026, 11, 16, 21, 0, 0, tzinfo=timezone.utc).timestamp(); d = tempfile.mkdtemp(); os.makedirs(os.path.join(d, "data"))
        def stamp(sec): return datetime.fromtimestamp(t0 + sec, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + ".000000+00:00"
        L = [f"{stamp(30 + i * 2.5)} h sshd[1]: Failed password for archi from 127.0.0.1 port {40000 + i} ssh2" for i in range(8)]
        L.append(f"{stamp(60)} h sshd[1]: Accepted password for archi from 127.0.0.1 port 41000 ssh2")
        _w(os.path.join(d, "data/auth.log"), "\n".join(L) + "\n")
        P, sid = [], 0
        for i in range(300):                                                      # port scan
            sid += 1; P.append(f"{t0 + i * .002}|{sid}|127.0.0.1|50000|127.0.0.1|{i + 1}|1|0|0|0|0")
        def session(start, sport, dport, n, plen, step):
            global_sid = len(P) + 100000
            P.append(f"{start}|{global_sid}|127.0.0.1|{sport}|127.0.0.1|{dport}|1|0|0|0|0")
            P.append(f"{start + .001}|{global_sid}|127.0.0.1|{dport}|127.0.0.1|{sport}|1|1|0|0|0")
            for k in range(n):
                a, b = ((sport, dport) if k % 2 == 0 else (dport, sport))
                P.append(f"{start + .01 + k * step}|{global_sid}|127.0.0.1|{a}|127.0.0.1|{b}|0|1|0|0|{plen}")
        session(t0 + 80, 40096, 4444, 30, 40, 1.0)                                # reverse shell
        for i in range(20): session(t0 + 120 + i * 10, 41000 + i, 8000, 2, 300, .05)  # beacon
        _w(os.path.join(d, "data/cap.txt"), "\n".join(P) + "\n")
        _w(os.path.join(d, "data/host.log"), f"{t0 + 80.5}|127.0.0.1|40096|127.0.0.1|4444|bash|4321\n")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "run_all.py"), "--auth-log", "data/auth.log", "--capture", "data/cap.txt",
                            "--hostlog", "data/host.log", "--year", "2026", "--report"], cwd=d, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        alerts = json.loads(_r(os.path.join(d, "output/all_alerts.json"))); types = [a["alert_type"] for a in alerts]
        for want in ("Port Scan", "SSH Brute Force followed by Successful Login", "C2 Beaconing", "Multi-Stage Attack: Full Kill Chain"):
            self.assertIn(want, types)
        self.assertTrue(any(t.startswith("Reverse Shell") for t in types))
        chain_alert = next(a for a in alerts if "Full Kill Chain" in a["alert_type"]); self.assertEqual(len(chain_alert["extra"]["stages"]), 4)
        reps = [f for f in os.listdir(os.path.join(d, "reports")) if f.startswith("INC-")]; self.assertEqual(len(reps), 1)
        md = _r(os.path.join(d, "reports", reps[0]))
        for s in ("Priority:** P1", "SUCCESSFUL login", "reverse shell", "C2 beaconing", "port scan", "OK"):
            self.assertIn(s, md)

if __name__ == "__main__": unittest.main()
