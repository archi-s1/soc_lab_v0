import sys, os, random, unittest
from datetime import datetime, timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detectors import c2_beacon as c2
from detectors import reverse_shell as rs
from detectors.ssh_bruteforce import Alert
import run_all

T0 = datetime(2026, 11, 16, 21, 0, 0)
def chan(intervals, sizes=None, src="127.0.0.1", dst="127.0.0.1", dport=8000):
    t, out = T0, []
    for i in range(len(intervals) + 1):
        sz = sizes[i] if sizes else 700
        out.append({"src": src, "dst": dst, "dport": dport, "start": t, "end": t, "established": True,
                    "out_bytes": sz // 2, "in_bytes": sz - sz // 2})
        if i < len(intervals): t += timedelta(seconds=intervals[i])
    return out
def beacon(jitter, seed, n=20, **kw):
    r = random.Random(seed)
    return chan([10 * (1 + r.uniform(-jitter, jitter)) for _ in range(n - 1)], [700 + r.randint(-15, 15) for _ in range(n)], **kw)
def human(seed, n=20):
    r = random.Random(seed)
    return chan([r.expovariate(1 / 10) for _ in range(n - 1)], [r.randint(300, 1500) for _ in range(n)])

class T(unittest.TestCase):
    def test_perfect_beacon_scores_100(self):
        a = c2.detect(chan([10] * 19), set()); self.assertEqual(len(a), 1)
        self.assertEqual(a[0].extra["score"], 100); self.assertEqual(a[0].severity, "high")
    def test_jittered_beacons_detected_across_seeds(self):
        for j in (0.2, 0.3):
            for s in range(30):
                self.assertEqual(len(c2.detect(beacon(j, s), set())), 1, (j, s))
    def test_random_human_like_traffic_never_alerts(self):          # NEGATIVE
        for s in range(30):
            self.assertEqual(c2.detect(human(s), set()), [], s)
    def test_gate_is_what_blocks_random_traffic(self):               # context points alone would pass the threshold
        self.assertTrue(any(c["score"] >= 60 for c in (c2.analyze(human(s), set())[0] for s in range(30))))
    def test_too_few_connections(self):                              # NEGATIVE
        self.assertEqual(c2.analyze(chan([10] * 4), set()), [])
    def test_missed_beat_tolerated(self):
        iv = [10] * 18; iv[8] = 20
        self.assertEqual(len(c2.detect(chan(iv), set())), 1)
    def test_known_destination_loses_rarity_points(self):
        base = c2.analyze(chan([10] * 19), set())[0]["score"]
        known = c2.analyze(chan([10] * 19), {"127.0.0.1:8000"})[0]["score"]
        self.assertEqual(base - known, 15)
    def test_no_baseline_gives_no_rarity_points(self):
        self.assertEqual(c2.analyze(chan([10] * 19), None)[0]["parts"]["rarity"], 0)
    def test_allow_list(self):
        self.assertEqual(c2.detect(chan([10] * 19), set(), {"127.0.0.1:8000"}), [])
    def test_fast_bursts_ignored(self):                              # page-load style, interval < 0.5s
        self.assertEqual(c2.analyze(chan([0.1] * 19), set()), [])
    def test_big_regular_downloads_score_lower_on_volume(self):
        small = c2.analyze(chan([10] * 19), set())[0]["parts"]["volume"]
        big = c2.analyze(chan([10] * 19, [50000] * 20), set())[0]["parts"]["volume"]
        self.assertGreater(small, big)
    def test_only_the_periodic_channel_alerts(self):
        r = random.Random(5); other = chan([r.expovariate(1 / 10) for _ in range(19)], [r.randint(300, 1500) for _ in range(20)], dst="10.9.9.9", dport=9000)
        a = c2.detect(chan([10] * 19) + other, set()); self.assertEqual([x.dst for x in a], ["127.0.0.1"])

    def test_kill_chain_with_beacon_stage_only(self):
        ssh = Alert(alert_type="SSH Brute Force followed by Successful Login", severity="critical", src="10.0.0.9", dst="victim",
                    first_seen=T0.isoformat(), last_seen=T0.isoformat(), reason="x", extra={"login_time": (T0 + timedelta(seconds=30)).isoformat(), "compromised_account": "u"})
        late = [dict(s, start=s["start"] + timedelta(seconds=60), src="10.0.0.5", dst="10.0.0.9") for s in chan([10] * 19)]
        for s in late: s["src"], s["dst"] = "10.0.0.5", "10.0.0.9"
        beac = c2.detect(late, set()); self.assertEqual(len(beac), 1)
        chain = run_all.correlate_killchain([ssh] + beac); self.assertEqual(len(chain), 1)
        self.assertIn("C2 beaconing", chain[0].reason)
        early = [dict(s, start=s["start"] - timedelta(seconds=900)) for s in late]
        self.assertEqual(run_all.correlate_killchain([ssh] + c2.detect(early, set())), [])

    def test_since_parsing(self):
        self.assertEqual(run_all.parse_since("Mon Nov 16 20:45:11 UTC 2026"), datetime(2026, 11, 16, 20, 45, 11))
        self.assertEqual(run_all.parse_since("2026-11-16T20:38:00"), datetime(2026, 11, 16, 20, 38))
        self.assertEqual(run_all.parse_since("2026-11-16 20:38:00"), datetime(2026, 11, 16, 20, 38))
        with self.assertRaises(SystemExit): run_all.parse_since("yesterday")

if __name__ == "__main__": unittest.main()
