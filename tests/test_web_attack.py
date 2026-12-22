import sys, os, time, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors import web_attack as wa

def _w(path, text):
    with open(path, "w") as fh: fh.write(text)

def row(t, ip, path, q): return f"{t}|{ip}|GET|{path}|{q}|200"

class T(unittest.TestCase):
    def test_sqli_tautology_and_union_detected(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.log")
        _w(p, "\n".join([row(1000, "10.0.0.9", "/search", "admin' OR '1'='1"),
                         row(1001, "10.0.0.9", "/search", "1 UNION SELECT username,password FROM users--")]) + "\n")
        al = wa.detect(wa.parse_access_log(p)); self.assertEqual(len(al), 1)
        self.assertEqual(al[0].alert_type, "Web Attack (SQL Injection)"); self.assertEqual(al[0].mitre[0]["id"], "T1190")
        self.assertIn("A03:2021", al[0].extra["owasp"][0])
    def test_xss_detected(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.log")
        _w(p, row(1000, "10.0.0.9", "/comment", "<script>document.location='http://evil'</script>") + "\n")
        al = wa.detect(wa.parse_access_log(p)); self.assertEqual(len(al), 1); self.assertIn("XSS", al[0].alert_type)
    def test_benign_queries_not_flagged(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.log")
        _w(p, "\n".join([row(1000, "10.0.0.5", "/search", "laptop"), row(1001, "10.0.0.5", "/comment", "great product!"),
                         row(1002, "10.0.0.5", "/search", "O'Brien")]) + "\n")       # a real apostrophe in a name, no SQL syntax
        self.assertEqual(wa.detect(wa.parse_access_log(p)), [])
    def test_mixed_sources_only_attacker_flagged(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.log")
        _w(p, "\n".join([row(1000, "10.0.0.5", "/search", "mouse"), row(1001, "10.0.0.9", "/search", "1--")]) + "\n")
        al = wa.detect(wa.parse_access_log(p)); self.assertEqual([a.src for a in al], ["10.0.0.9"])
    def test_severity_scales_with_attempts(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.log")
        rows = [row(1000 + i, "10.0.0.9", "/search", "1' OR '1'='1") for i in range(4)]
        al = wa.detect(wa.parse_access_log("/".join([d, "m.log"]) if False else (_w(os.path.join(d, "m.log"), "\n".join(rows) + "\n") or os.path.join(d, "m.log"))))
        self.assertEqual(al[0].severity, "high")

class TLiveApp(unittest.TestCase):
    """Runs the actual Flask app in-process (no network) and feeds its own access.log to the detector."""
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.log = os.path.join(self.d, "access.log")
        sys.argv = ["webapp_vuln.py", "--log", self.log]
        import importlib
        import tools.webapp_vuln as app_mod
        importlib.reload(app_mod)
        self.app_mod = app_mod; self.client = app_mod.app.test_client()
    def test_benign_then_attack_sequence(self):
        self.client.get("/search?q=laptop"); self.client.get("/comment?msg=nice")
        self.assertEqual(wa.detect(wa.parse_access_log(self.log)), [])
        self.client.get("/search?q=" + "admin' OR '1'='1")
        self.client.get("/comment?msg=" + "<img src=x onerror=alert(1)>")
        al = wa.detect(wa.parse_access_log(self.log))
        self.assertEqual(len(al), 1); self.assertIn("SQL Injection", al[0].alert_type); self.assertIn("XSS", al[0].alert_type)
        self.assertEqual(sorted(al[0].iocs["path"]), ["/comment", "/search"])

if __name__ == "__main__": unittest.main()
