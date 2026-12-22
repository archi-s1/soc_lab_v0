import sys, os, unittest, tempfile, subprocess
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from analysis import baseline as bl
from detectors.port_scan import detect as scan_detect
from detectors import port_scan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def gen(mode, seed):
    d = tempfile.mkdtemp(); f, a = os.path.join(d, "f.txt"), os.path.join(d, "a.log")
    subprocess.run([sys.executable, os.path.join(ROOT, "tools/gen_sample_flows.py"), mode, f, a, str(seed)], check=True, capture_output=True)
    return f, a
def windows(mode, seed):
    f, a = gen(mode, seed); return bl.compute_windows(bl.load_flows(f), bl.auth_fail_times(a, 2026), 10)

class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = bl.build_baseline(windows("normal", 1), 10)
    def test_baseline_needs_enough_data(self):
        with self.assertRaises(ValueError): bl.build_baseline(windows("normal", 1)[:3], 10)
    def test_normal_traffic_no_anomaly(self):                 # NEGATIVE test (different random normal sample)
        self.assertEqual(bl.analyze(windows("normal", 2), self.base), [])
    def test_attack_detected_with_expected_metrics(self):      # POSITIVE test
        al = bl.analyze(windows("attack", 3), self.base)
        self.assertGreaterEqual(len(al), 2)
        metrics = set().union(*[set(a.extra["metrics"]) for a in al])
        self.assertTrue({"unique_dst_ports", "auth_failures"} <= metrics)
        self.assertTrue(all(a.src == "192.168.56.10" for a in al))
    def test_higher_z_threshold_reduces_alerts(self):
        w = windows("attack", 3)
        self.assertLessEqual(len(bl.analyze(w, self.base, 1000)), len(bl.analyze(w, self.base, 3)))
    def test_anomaly_linked_to_rule_alerts(self):
        f, a = gen("attack", 3)
        rows = port_scan.parse_csv  # (not used) rule alert built from the same flows:
        flows = bl.load_flows(f)
        from datetime import datetime, timezone
        sc = scan_detect([{"time": datetime.fromtimestamp(x["t"], timezone.utc).replace(tzinfo=None), "src": x["src"], "dst": x["dst"], "dport": x["dport"]} for x in flows if x["syn"]])
        an = bl.explain(bl.analyze(bl.compute_windows(flows, bl.auth_fail_times(a, 2026), 10), self.base), sc)
        self.assertTrue(any(x.extra["explained_by"] for x in an))
        un = bl.explain(bl.analyze(bl.compute_windows(flows, bl.auth_fail_times(a, 2026), 10), self.base), [])
        self.assertTrue(all("UNEXPLAINED" in x.extra["status"] for x in un))
    def test_tshark_line_conversion(self):
        p = "1700000000.1|10.0.0.1|8.8.8.8||53|0|0|90|example.com|0".split("|")
        self.assertEqual(bl._from_tshark(p), "1700000000.1|10.0.0.1|8.8.8.8|53|0|90|example.com")
        syn = "1700000000.1|10.0.0.1|10.0.0.2|22||1|0|74||".split("|")
        self.assertEqual(bl._from_tshark(syn).split("|")[4], "1")
        synack = "1700000000.1|10.0.0.2|10.0.0.1|5555||1|1|74||".split("|")
        self.assertEqual(bl._from_tshark(synack).split("|")[4], "0")

if __name__ == "__main__": unittest.main()
