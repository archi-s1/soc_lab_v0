
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from investigation.pipeline import build_reports
from detectors.ssh_bruteforce import parse_auth_log

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", default="output/all_alerts.json"); ap.add_argument("--manifest", default="output/evidence_manifest.json")
    ap.add_argument("--evidence", action="append", help="evidence file used in this analysis (repeatable); default: every file in the manifest")
    ap.add_argument("--auth-log"); ap.add_argument("--year", type=int); ap.add_argument("--enrich", action="store_true")
    ap.add_argument("--min-priority", default="P4", choices=["P1", "P2", "P3", "P4"]); ap.add_argument("--out", default="reports")
    ap.add_argument("--gap", type=int, default=900, help="max seconds between alerts of the same incident")
    a = ap.parse_args()
    with open(a.alerts) as fh: alerts = json.load(fh)
    ev = parse_auth_log(a.auth_log, a.year) if a.auth_log else []
    incs, files = build_reports(alerts, a.out, a.manifest, ev, a.enrich, a.min_priority, a.gap, evidence_files=a.evidence)
    for i in sorted(incs, key=lambda i: (i["priority"], i["start"])):
        print(f"{i['id']}  {i['priority']}  {i['start'][:19]}  {len(i['alerts'])} alert(s)  {i['verdict']}")
    print(f"{len(files)} report(s) -> {a.out}/  (index: {a.out}/INDEX.md, hashes: {a.out}/SHA256SUMS)")
