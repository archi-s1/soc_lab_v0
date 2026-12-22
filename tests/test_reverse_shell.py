import sys, os, unittest, tempfile
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors import reverse_shell as rs
from detectors.ssh_bruteforce import parse_auth_log, detect as ssh_detect
from detectors.port_scan import detect as scan_detect
from analysis import baseline as bl
from common.evidence import add_to_manifest
from run_all import correlate_killchain

T0 = datetime(2026, 11, 15, 14, 0, 0, tzinfo=timezone.utc).timestamp()
def pkt(t, sid, src, sport, dst, dport, syn=0, ack=0, fin=0, plen=0):
    return {"t": t, "stream": str(sid), "src": src, "sport": sport, "dst": dst, "dport": dport,
            "syn": bool(syn), "ack": bool(ack), "fin": bool(fin), "rst": False, "plen": plen}
def session(sid, dport, dur, n, plen, t0=T0, ini=("10.0.0.5", 50000), dst="10.0.0.9", established=True):
    out = [pkt(t0, sid, ini[0], ini[1], dst, dport, syn=1)]
    if established:
        out += [pkt(t0 + .001, sid, dst, dport, ini[0], ini[1], syn=1, ack=1), pkt(t0 + .002, sid, ini[0], ini[1], dst, dport, ack=1)]
        for i in range(n):
            a, b = (ini, (dst, dport)) if i % 2 == 0 else ((dst, dport), ini)
            out.append(pkt(t0 + 0.1 + i * dur / max(n, 1), sid, a[0], a[1], b[0], b[1], ack=1, plen=plen))
    return out
def run(pkts, host=(), known=None, allow=()): return rs.detect(rs.build_streams(pkts), host, known, allow)

def _w(path, text):
    with open(path, "w") as fh: fh.write(text)

class T(unittest.TestCase):
    def test_reverse_shell_network_only(self):
        a = run(session(1, 4444, 30, 40, 60)); self.assertEqual(len(a), 1); self.assertEqual(a[0].severity, "medium")
        self.assertEqual(a[0].extra["risk_score"], 65)
    def test_unseen_in_baseline_raises_score(self):
        a = run(session(1, 4444, 30, 40, 60), known={"10.0.0.9:22"}); self.assertEqual(a[0].severity, "high")
    def test_interactive_ssh_session_not_flagged(self):          # NEGATIVE
        self.assertEqual(run(session(1, 22, 60, 80, 60), known={"10.0.0.9:22"}), [])
    def test_big_https_download_not_flagged(self):               # NEGATIVE
        self.assertEqual(run(session(1, 443, 20, 200, 1400)), [])
    def test_port_scan_syns_not_flagged(self):                   # NEGATIVE: never established
        self.assertEqual(run(session(1, 4444, 1, 0, 0, established=False)), [])
    def test_short_rare_port_connection_below_threshold(self):   # NEGATIVE
        self.assertEqual(run(session(1, 8081, 1, 2, 50), known=set()), [])
    def test_allow_port_suppresses(self):
        self.assertEqual(run(session(1, 4444, 30, 40, 60), allow={4444}), [])
    def test_host_and_network_merge_to_critical(self):
        h = [{"time": datetime(2026, 11, 15, 14, 0, 1), "local_ip": "10.0.0.5", "local_port": 50000, "peer_ip": "10.0.0.9",
              "peer_port": 4444, "proc": "bash", "pid": "4321"}]
        a = run(session(1, 4444, 30, 40, 60), h); self.assertEqual(len(a), 1)
        self.assertEqual(a[0].severity, "critical"); self.assertEqual(a[0].extra["process"], "bash")
    def test_host_only_shell_socket_and_server_side_ignored(self):
        t = datetime(2026, 11, 15, 14, 0, 1)
        h = [{"time": t, "local_ip": "127.0.0.1", "local_port": 44444, "peer_ip": "127.0.0.1", "peer_port": 4444, "proc": "bash", "pid": "7"},
             {"time": t, "local_ip": "127.0.0.1", "local_port": 4444, "peer_ip": "127.0.0.1", "peer_port": 44444, "proc": "nc", "pid": "8"},
             {"time": t, "local_ip": "10.0.0.5", "local_port": 51000, "peer_ip": "10.0.0.9", "peer_port": 22, "proc": "ssh", "pid": "9"}]
        a = rs.detect([], h); self.assertEqual(len(a), 1); self.assertEqual(a[0].extra["evidence_sources"], "host")
    def test_ss_parser(self):
        e = rs.parse_ss_line('0      0      127.0.0.1:44444  127.0.0.1:4444  users:(("bash",pid=1234,fd=255))')
        self.assertEqual((e["local_port"], e["peer_port"], e["proc"], e["pid"]), (44444, 4444, "bash", "1234"))
        e = rs.parse_ss_line('0 0 [::ffff:10.0.0.5]:50000 [::ffff:10.0.0.9]:22'); self.assertEqual((e["local_ip"], e["proc"]), ("10.0.0.5", ""))
    def test_tshark_conversion(self):
        p = "1700000000.1|3|10.0.0.5|50000|10.0.0.9|4444|1|0|0|0|0".split("|")
        self.assertEqual(rs._from_tshark(p).split("|")[6:8], ["1", "0"])
        self.assertIsNone(rs._from_tshark("1|||||||||".split("|") + [""]))

    def test_kill_chain_correlation_and_ordering(self):
        d = tempfile.mkdtemp(); f = os.path.join(d, "a.log")
        L = [f"2026-11-15T14:00:{i:02d}.000000+00:00 h sshd[1]: Failed password for u from 10.0.0.9 port {i} ssh2" for i in range(6)]
        L.append("2026-11-15T14:00:20.000000+00:00 h sshd[1]: Accepted password for u from 10.0.0.9 port 99 ssh2")
        _w(f, "\n".join(L) + "\n")
        ssh = ssh_detect(parse_auth_log(f)); self.assertEqual(ssh[0].severity, "critical")
        late = rs.detect(rs.build_streams(session(1, 4444, 30, 40, 60, t0=T0 + 30, ini=("10.0.0.5", 50000), dst="10.0.0.9")))
        chain = correlate_killchain(ssh + late); self.assertEqual(len(chain), 1)
        self.assertIn("Full Kill Chain", chain[0].alert_type)
        early = rs.detect(rs.build_streams(session(1, 4444, 30, 40, 60, t0=T0 - 600)))   # shell BEFORE login
        self.assertEqual(correlate_killchain(ssh + early), [])

    def test_manifest_first_hash_wins(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "e.log"); m = os.path.join(d, "m.json"); open(p, "w").close()
        self.assertIn("NEW", add_to_manifest([p], m)[p]); self.assertEqual(add_to_manifest([p], m)[p], "OK")
        _w(p, "b"); self.assertIn("MODIFIED", add_to_manifest([p], m)[p]); self.assertIn("MODIFIED", add_to_manifest([p], m)[p])

    def test_dns_only_anomaly_is_attributed(self):
        flows = [{"t": T0 + w * 10 + 1, "src": "10.0.0.5", "dst": "10.0.0.1", "dport": 53, "syn": False, "len": 80, "dns": "a.com"} for w in range(12)]
        base = bl.build_baseline(bl.compute_windows(flows, [], 10), 10)
        burst = flows + [{"t": T0 + 125 + i * .1, "src": "10.0.0.5", "dst": "10.0.0.1", "dport": 53, "syn": False, "len": 80, "dns": "evil.example"} for i in range(60)]
        al = bl.analyze(bl.compute_windows(burst, [], 10), base)
        self.assertEqual(al[0].src, "10.0.0.5"); self.assertIn("evil.example", al[0].iocs["domains"])

if __name__ == "__main__": unittest.main()
