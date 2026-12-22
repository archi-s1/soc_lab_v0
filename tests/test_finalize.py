import sys, os, json, zipfile, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import finalize

def _w(path, obj):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w") as fh: json.dump(obj, fh)

ALERTS = [{"alert_id": "A1", "alert_type": "Port Scan", "severity": "high", "src": "1.1.1.1", "dst": "2.2.2.2",
          "first_seen": "2026-11-20T10:00:00", "last_seen": "2026-11-20T10:00:01", "reason": "r", "evidence": [], "iocs": {},
          "mitre": [{"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"}], "extra": {}},
          {"alert_id": "A2", "alert_type": "SSH Brute Force followed by Successful Login", "severity": "critical", "src": "1.1.1.1",
          "dst": "2.2.2.2", "first_seen": "2026-11-20T10:00:05", "last_seen": "2026-11-20T10:00:30", "reason": "r", "evidence": [],
          "iocs": {}, "mitre": [{"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access"}],
          "extra": {"login_time": "2026-11-20T10:00:30"}}]
TUNING = [{"name": "v1", "overall": {"alerts": 10, "tp": 6, "fp": 4, "precision": 0.6}},
          {"name": "v2", "overall": {"alerts": 6, "tp": 6, "fp": 0, "precision": 1.0}}]

class T(unittest.TestCase):
    def test_render_uses_live_numbers(self):
        incs = finalize.incidents.group(ALERTS)
        md = finalize.render(ALERTS, incs, TUNING, {"data/x": "abc123"}, "t")
        self.assertIn("| Port Scan | 1 |", md); self.assertIn("| SSH Brute Force followed by Successful Login | 1 |", md)
        self.assertIn("T1046", md); self.assertIn("T1110.001", md)
        self.assertIn("10 -> 6", md); self.assertIn("40%", md); self.assertIn("abc123", md)
    def test_render_handles_no_tuning_yet(self):
        md = finalize.render(ALERTS, finalize.incidents.group(ALERTS), [], {}, "t")
        self.assertIn("Not yet run for this submission", md)
    def test_build_produces_report_and_zip_excluding_data(self):
        d = tempfile.mkdtemp(); root = os.path.join(d, "proj"); os.makedirs(root)
        _w(os.path.join(root, "output/all_alerts.json"), ALERTS); _w(os.path.join(root, "output/tuning_results.json"), TUNING)
        _w(os.path.join(root, "output/evidence_manifest.json"), {"files": {"data/x.pcap": "deadbeef"}})
        os.makedirs(os.path.join(root, "data")); open(os.path.join(root, "data/secret.pcap"), "w").close()
        os.makedirs(os.path.join(root, "reports")); open(os.path.join(root, "reports/INC-1.md"), "w").write("hi")
        out = os.path.join(root, "submission")
        rp, zp, incs = finalize.build(os.path.join(root, "output/all_alerts.json"), os.path.join(root, "reports"),
                                      os.path.join(root, "output/tuning_results.json"), os.path.join(root, "output/evidence_manifest.json"),
                                      out, include_data=False, project_root=root)
        self.assertTrue(os.path.exists(rp)); self.assertEqual(len(incs), 1)  # same IP, close in time -> one incident
        with zipfile.ZipFile(zp) as z:
            names = z.namelist()
            self.assertIn("FINAL_REPORT.md", names); self.assertIn("reports/INC-1.md", names)
            self.assertFalse(any(n.startswith("data/") for n in names))
    def test_include_data_flag_keeps_data(self):
        d = tempfile.mkdtemp(); root = os.path.join(d, "proj"); os.makedirs(os.path.join(root, "data"))
        open(os.path.join(root, "data/keep.pcap"), "w").close()
        _w(os.path.join(root, "output/all_alerts.json"), [])
        out = os.path.join(root, "submission")
        _, zp, _ = finalize.build(os.path.join(root, "output/all_alerts.json"), os.path.join(root, "reports"), None, None, out, include_data=True, project_root=root)
        with zipfile.ZipFile(zp) as z: self.assertIn("data/keep.pcap", z.namelist())

if __name__ == "__main__": unittest.main()
