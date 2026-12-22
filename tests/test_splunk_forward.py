import sys, os, json, threading, unittest, http.server
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools import splunk_forward as sf

class MockHEC(http.server.BaseHTTPRequestHandler):
    received, fail_times = [], 0
    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        if MockHEC.fail_times > 0:
            MockHEC.fail_times -= 1; self.send_response(500); self.end_headers(); return
        if auth != "Splunk good-token":
            self.send_response(401); self.end_headers(); return
        length = int(self.headers["Content-Length"]); body = self.rfile.read(length)
        MockHEC.received.append(body); self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

def start_server():
    srv = http.server.HTTPServer(("127.0.0.1", 0), MockHEC)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]

ALERTS = [{"alert_id": "A1", "alert_type": "Port Scan", "severity": "high", "first_seen": "2026-11-20T10:00:00",
          "last_seen": "2026-11-20T10:00:01", "src": "1.1.1.1", "dst": "2.2.2.2", "reason": "r", "evidence": [], "iocs": {}, "mitre": [], "extra": {}}]

class T(unittest.TestCase):
    def test_hec_event_shape(self):
        ev = sf.to_hec_events(ALERTS, "soclab", "soc_lab")
        self.assertEqual(ev[0]["index"], "soclab"); self.assertEqual(ev[0]["sourcetype"], "soclab:alert")
        self.assertEqual(ev[0]["event"]["alert_id"], "A1")
    def test_send_against_real_http_server(self):
        srv, port = start_server(); MockHEC.received = []
        n = sf.send(sf.to_hec_events(ALERTS * 3, "soclab", "soc_lab"), f"http://127.0.0.1:{port}/collector", "good-token")
        self.assertEqual(n, 3); self.assertEqual(len(MockHEC.received), 1)       # batched into one POST (batch_size=50)
        payload = MockHEC.received[0].decode().splitlines(); self.assertEqual(len(payload), 3)
        srv.shutdown(); srv.server_close()
    def test_wrong_token_raises(self):
        srv, port = start_server()
        with self.assertRaises(RuntimeError):
            sf.send(sf.to_hec_events(ALERTS, "soclab", "soc_lab"), f"http://127.0.0.1:{port}/collector", "bad-token", retries=1)
        srv.shutdown(); srv.server_close()
    def test_retries_then_succeeds(self):
        srv, port = start_server(); MockHEC.received = []; MockHEC.fail_times = 2
        n = sf.send(sf.to_hec_events(ALERTS, "soclab", "soc_lab"), f"http://127.0.0.1:{port}/collector", "good-token", retries=3, backoff=0.01)
        self.assertEqual(n, 1); srv.shutdown(); srv.server_close()
    def test_batching_splits_large_sets(self):
        srv, port = start_server(); MockHEC.received = []
        n = sf.send(sf.to_hec_events(ALERTS * 120, "soclab", "soc_lab"), f"http://127.0.0.1:{port}/collector", "good-token", batch_size=50)
        self.assertEqual(n, 120); self.assertEqual(len(MockHEC.received), 3)      # 50+50+20
        srv.shutdown(); srv.server_close()
    def test_dry_run_cli(self):
        import tempfile, subprocess
        d = tempfile.mkdtemp(); p = os.path.join(d, "a.json")
        with open(p, "w") as fh: json.dump(ALERTS, fh)
        r = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools/splunk_forward.py"),
                            "--alerts", p, "--dry-run"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0); self.assertIn("event(s) would be sent", r.stdout)

if __name__ == "__main__": unittest.main()
