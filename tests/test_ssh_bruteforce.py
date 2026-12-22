import sys, os, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors.ssh_bruteforce import parse_auth_log, detect
from common.evidence import build_manifest, verify_manifest

def mk(lines):
    f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False); f.write("\n".join(lines) + "\n"); f.close(); return f.name

class T(unittest.TestCase):
    def test_single_typo_no_alert(self):
        p = mk(["Nov 11 10:00:00 v sshd[1]: Failed password for bob from 10.0.0.5 port 1 ssh2"])
        self.assertEqual(detect(parse_auth_log(p, 2026)), [])
    def test_burst_alerts(self):
        p = mk([f"Nov 11 10:00:{i:02d} v sshd[1]: Failed password for root from 10.0.0.9 port {i} ssh2" for i in range(8)])
        a = detect(parse_auth_log(p, 2026)); self.assertEqual(len(a), 1); self.assertEqual(a[0].severity, "high")
    def test_slow_attempts_no_alert(self):
        p = mk([f"Nov 11 10:{i:02d}:00 v sshd[1]: Failed password for root from 10.0.0.9 port {i} ssh2" for i in range(8)])
        self.assertEqual(detect(parse_auth_log(p, 2026)), [])
    def test_success_after_is_critical(self):
        L = [f"Nov 11 10:00:{i:02d} v sshd[1]: Failed password for root from 10.0.0.9 port {i} ssh2" for i in range(6)]
        L.append("Nov 11 10:01:00 v sshd[1]: Accepted password for root from 10.0.0.9 port 99 ssh2")
        a = detect(parse_auth_log(mk(L), 2026)); self.assertEqual(a[0].severity, "critical")
    def test_iso_timestamps_and_ipv6(self):
        L = [f"2026-11-12T14:38:{50+i:02d}.000000+00:00 h sshd[1]: Failed password for archi from {'::1' if i % 2 else '127.0.0.1'} port {i} ssh2" for i in range(6)]
        a = detect(parse_auth_log(mk(L)))
        self.assertEqual(len(a), 1); self.assertEqual(a[0].src, "127.0.0.1")
    def test_evidence_tamper_detected(self):
        p = mk(["x"]); m = os.path.join(tempfile.mkdtemp(), "m.json"); build_manifest([p], m)
        self.assertEqual(verify_manifest(m)[p], "OK")
        with open(p, "a") as fh: fh.write("tampered")
        self.assertEqual(verify_manifest(m)[p], "MODIFIED")

if __name__ == "__main__": unittest.main()
