"""Regression tests for problems found by reading real full-chain output (Phase 6 review)."""
import sys, os, json, tempfile, unittest
from datetime import datetime, timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors.port_scan import detect
from analysis import baseline as bl
from detectors.ssh_bruteforce import Alert
from investigation import incidents, iocs
from investigation.pipeline import build_reports
from common.evidence import add_to_manifest

T0 = datetime(2026, 11, 17, 21, 40, 10)
def _w(path, text):
    with open(path, "w") as fh: fh.write(text)

class T(unittest.TestCase):
    def test_scan_episode_not_stretched_by_repeat_syn(self):
        rows = [{"time": T0 + timedelta(milliseconds=i), "src": "127.0.0.1", "dst": "127.0.0.1", "dport": i + 1} for i in range(1000)]
        rows.append({"time": T0 + timedelta(seconds=8.6), "src": "127.0.0.1", "dst": "127.0.0.1", "dport": 22})   # first SSH attempt
        a = detect(rows); self.assertEqual(len(a), 1)
        self.assertLess((datetime.fromisoformat(a[0].last_seen) - datetime.fromisoformat(a[0].first_seen)).total_seconds(), 2)
        self.assertGreater(a[0].extra["ports_per_sec"], 500)
    def test_scan_still_detected_with_slow_port_stream(self):
        rows = [{"time": T0 + timedelta(seconds=i * 0.5), "src": "a", "dst": "b", "dport": i + 1} for i in range(40)]
        self.assertEqual(len(detect(rows)), 1)

    def _base(self):
        flows = [{"t": 1e9 + w * 10 + 1, "src": "10.0.0.5", "dst": "10.0.0.1", "dport": 53, "syn": False, "len": 1000, "dns": "a.com"} for w in range(14)]
        return bl.build_baseline(bl.compute_windows(flows, [], 10), 10), flows
    def test_bytes_only_window_is_attributed_to_busiest_host_pair(self):
        base, flows = self._base()
        flows += [{"t": 1e9 + 145 + i * .01, "src": "172.28.50.154", "dst": "185.125.190.48", "dport": 443, "syn": False, "len": 60000, "dns": None} for i in range(50)]
        al = bl.analyze(bl.compute_windows(flows, [], 10), base)
        self.assertEqual(len(al), 1); self.assertEqual((al[0].src, al[0].dst), ("172.28.50.154", "185.125.190.48"))
        self.assertEqual(al[0].extra["hosts"], ["172.28.50.154", "185.125.190.48"]); self.assertNotIn("unknown", al[0].iocs["ip"])
    def test_explain_requires_same_hosts(self):
        base, flows = self._base()
        flows += [{"t": 1e9 + 145 + i * .01, "src": "172.28.50.154", "dst": "185.125.190.48", "dport": 443, "syn": False, "len": 60000, "dns": None} for i in range(50)]
        an = bl.analyze(bl.compute_windows(flows, [], 10), base)
        shell = Alert(alert_type="Reverse Shell / Suspicious Outbound Session", severity="critical", src="127.0.0.1", dst="127.0.0.1",
                      first_seen=an[0].first_seen, last_seen=an[0].last_seen, reason="r", iocs={"ip": ["127.0.0.1"]})
        self.assertIn("UNEXPLAINED", bl.explain(an, [shell])[0].extra["status"])          # same time, different hosts
        related = Alert(alert_type="C2 Beaconing", severity="high", src="172.28.50.154", dst="185.125.190.48",
                        first_seen=an[0].first_seen, last_seen=an[0].last_seen, reason="r", iocs={"ip": ["185.125.190.48"]})
        self.assertEqual(bl.explain(bl.analyze(bl.compute_windows(flows, [], 10), base), [related])[0].extra["status"], "explained by rule-based detection")
    def test_tunable_analyze_parameters(self):
        base, flows = self._base()
        flows += [{"t": 1e9 + 145 + i * .01, "src": "x", "dst": "y", "dport": 443, "syn": False, "len": 60000, "dns": None} for i in range(50)]
        w = bl.compute_windows(flows, [], 10)
        self.assertEqual(len(bl.analyze(w, base, 3.0, 1)), 1)
        self.assertEqual(len(bl.analyze(w, base, 3.0, 2)), 0)                              # bytes alone no longer enough
        self.assertEqual(len(bl.analyze(w, base, 3.0, 2, high_signal=("bytes",))), 1)      # unless bytes is declared high-signal
        self.assertEqual(len(bl.analyze(w, base, 1e6, 1)), 0)
    def test_lower_std_floor_catches_slow_bruteforce(self):
        flows = [{"t": 1e9 + w * 10 + 1, "src": "a", "dst": "b", "dport": 22, "syn": False, "len": 100, "dns": None} for w in range(14)]
        base = bl.build_baseline(bl.compute_windows(flows, [], 10), 10)
        fails = [1e9 + 50 + k * 3 for k in range(10)]; w = bl.compute_windows(flows, fails, 10)         # ~3-4 failures per window
        self.assertEqual(bl.analyze(w, base, 3.0), [])
        self.assertTrue(bl.analyze(w, base, 3.0, min_std={"auth_failures": 0.75}))

    def test_ioc_never_lists_unknown(self):
        a = {"alert_id": "N", "alert_type": "Behavioral Anomaly", "severity": "low", "src": "unknown", "dst": "unknown", "first_seen": T0.isoformat(),
             "last_seen": T0.isoformat(), "reason": "r", "evidence": [], "iocs": {"ip": ["unknown", "185.125.190.48"]}, "mitre": [], "extra": {}}
        inc = incidents.group([a])[0]; vals = {r["value"] for r in iocs.extract(inc)}
        self.assertNotIn("unknown", vals); self.assertIn("185.125.190.48", vals)
        self.assertTrue(next(r for r in iocs.extract(inc) if r["value"] == "185.125.190.48")["shareable"])

    def test_report_lists_only_this_runs_evidence(self):
        d = tempfile.mkdtemp(); cwd = os.getcwd(); os.chdir(d)
        try:
            _w("old.pcap", "a"); _w("new.pcap", "b"); add_to_manifest(["old.pcap"], "m.json"); add_to_manifest(["new.pcap"], "m.json")
            a = {"alert_id": "S", "alert_type": "Port Scan", "severity": "high", "src": "1.1.1.1", "dst": "v", "first_seen": T0.isoformat(), "last_seen": T0.isoformat(),
                 "reason": "r", "evidence": [], "iocs": {"ip": ["1.1.1.1"]}, "mitre": [], "extra": {"distinct_ports": 5, "ports_per_sec": 1}}
            _, files = build_reports([a], "rep", "m.json", evidence_files=["new.pcap"])
            with open(files[0]) as fh: md = fh.read()
            self.assertIn("new.pcap", md); self.assertNotIn("old.pcap", md)
        finally:
            os.chdir(cwd)

if __name__ == "__main__": unittest.main()
