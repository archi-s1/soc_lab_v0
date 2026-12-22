import sys, os, unittest
from datetime import datetime, timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors.port_scan import detect
from detectors import ssh_bruteforce
from run_all import correlate
T0 = datetime(2026, 11, 11, 10, 0, 0)
def rows(src, ports, step=0.05, t0=T0, dst="10.0.0.1"):
    return [{"time": t0 + timedelta(seconds=i * step), "src": src, "dst": dst, "dport": p} for i, p in enumerate(ports)]

class T(unittest.TestCase):
    def test_fast_scan_detected(self):
        a = detect(rows("10.0.0.9", range(1, 201))); self.assertEqual(len(a), 1)
        self.assertEqual(a[0].severity, "high"); self.assertEqual(a[0].extra["distinct_ports"], 200)
    def test_normal_traffic_no_alert(self):
        self.assertEqual(detect(rows("10.0.0.5", [80, 443, 22] * 30, step=1)), [])
    def test_repeated_same_port_not_scan(self):
        self.assertEqual(detect(rows("10.0.0.5", [22] * 500, step=0.01)), [])
    def test_slow_scan_missed_by_default_caught_with_long_window(self):
        r = rows("10.0.0.9", range(1, 31), step=10)           # 30 ports over 5 min
        self.assertEqual(detect(r), []); self.assertEqual(len(detect(r, window=400)), 1)
    def test_allowlist(self):
        self.assertEqual(detect(rows("10.0.0.9", range(1, 201)), allowlist=("10.0.0.9",)), [])
    def test_correlation_scan_then_ssh(self):
        scan = detect(rows("10.0.0.9", range(1, 201)))
        L = [f"{(T0 + timedelta(minutes=1, seconds=i)).strftime('%Y-%m-%dT%H:%M:%S')}.000000+00:00 h sshd[1]: Failed password for u from 10.0.0.9 port {i} ssh2" for i in range(6)]
        import tempfile; f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False); f.write("\n".join(L) + "\n"); f.close()
        ssh = ssh_bruteforce.detect(ssh_bruteforce.parse_auth_log(f.name))
        c = correlate(scan + ssh); self.assertEqual(len(c), 1); self.assertEqual(c[0].severity, "critical")

class TFlow(unittest.TestCase):
    def test_flow_text_loader(self):
        import tempfile
        f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        f.write("\n".join(f"{1.7e9 + i * .01:.6f}|10.0.0.9|10.0.0.1|{i + 1}|1|58|" for i in range(50)) + "\n10.0|bad\n"); f.close()
        from detectors.port_scan import load
        self.assertEqual(len(detect(load(f.name))), 1)

if __name__ == "__main__": unittest.main()
