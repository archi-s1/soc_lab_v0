
import argparse, json, os, shutil, zipfile
from datetime import datetime, timezone
from investigation import incidents

def _j(path, default=None):
    if path and os.path.exists(path):
        with open(path) as fh: return json.load(fh)
    return default

def counts_by(alerts, key):
    c = {}
    for a in alerts: c[a[key]] = c.get(a[key], 0) + 1
    return dict(sorted(c.items(), key=lambda kv: -kv[1]))

def mitre_table(alerts):
    seen = {}
    for a in alerts:
        for m in a.get("mitre", []): seen.setdefault(m["id"], m["name"] + " (" + m["tactic"] + ")")
    return sorted(seen.items())

def tuning_summary(tuning):
    if not tuning or len(tuning) < 2: return None
    a, b = tuning[0]["overall"], tuning[-1]["overall"]
    red = lambda p, q: "n/a" if not p else f"{(p - q) / p * 100:.0f}%"
    return {"before": tuning[0]["name"], "after": tuning[-1]["name"], "alerts_before": a["alerts"], "alerts_after": b["alerts"],
            "alert_reduction": red(a["alerts"], b["alerts"]), "fp_before": a["fp"], "fp_after": b["fp"],
            "fp_reduction": red(a["fp"], b["fp"]), "precision_before": a.get("precision"), "precision_after": b.get("precision")}

def render(alerts, incs, tuning, manifest, generated):
    by_type = counts_by(alerts, "alert_type"); by_sev = counts_by(alerts, "severity")
    ts = tuning_summary(tuning)
    L = ["# Final Project Report", "", "**End-to-End SOC Investigation and Detection Engineering Lab**", "",
         f"Generated {generated} from this run's own output - every number below is read from the actual files produced, not typed by hand.", "",
         "## 1. What was built", "",
         "A controlled lab reproducing four attack techniques end-to-end: generation -> telemetry -> detection rule -> "
         "SOC alert -> investigation -> IOC/ATT&CK mapping -> incident report -> detection tuning. An existing SIEM "
         "(Splunk) is used only as the investigation UI; all detection logic is custom Python, as scoped in the synopsis.", "",
         "## 2. Alert summary (this run)", "", "| Alert type | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in by_type.items()] + ["",
         "| Severity | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in by_sev.items()] + ["",
         f"Total alerts: **{len(alerts)}**", "",
         "## 3. MITRE ATT&CK techniques observed", "", "| Technique | Name (tactic) |", "|---|---|"] + \
         [f"| {k} | {v} |" for k, v in mitre_table(alerts)] + ["",
         "## 4. Incidents (triage)", "", "| Incident | Priority | Alerts | Verdict |", "|---|---|---|---|"] + \
         [f"| {i['id']} | {i['priority']} | {len(i['alerts'])} | {i['verdict']} |" for i in incs] + ["", "## 5. Detection tuning result", ""]
    if ts:
        L += [f"Rule set **{ts['before']}** -> **{ts['after']}**: alerts {ts['alerts_before']} -> {ts['alerts_after']} "
              f"({ts['alert_reduction']} reduction), false positives {ts['fp_before']} -> {ts['fp_after']} ({ts['fp_reduction']} reduction), "
              f"precision {ts['precision_before']} -> {ts['precision_after']}. Full breakdown: `reports/TUNING.md`.", ""]
    else:
        L += ["Not yet run for this submission - see `tuning/evaluate.py` (Phase 7).", ""]
    L += ["## 6. Evidence integrity", ""]
    if manifest:
        L += ["| File | SHA-256 |", "|---|---|"] + [f"| {p} | `{h}` |" for p, h in manifest.items()]
    else:
        L += ["No evidence manifest found for this run."]
    L += ["", "## 7. Reproducing this result", "",
         "```", "python3 -m unittest discover tests", "python3 run_all.py --auth-log <auth.log> --capture <capture> "
         "--hostlog <hostlog> --baseline output/baseline.json --rules tuning/rules_v2.json --report --year 2026",
         "python3 tuning/evaluate.py --dataset tuning/dataset.json --rules tuning/rules_v1.json tuning/rules_v2.json --report reports/TUNING.md",
         "```", "", "See `README.md` and `DEMO.md` for the full phase-by-phase and live-demonstration instructions.", ""]
    return "\n".join(L)

def build(alerts_path, reports_dir, tuning_path, manifest_path, out_dir, include_data=False, project_root="."):
    alerts = _j(alerts_path, []); tuning = _j(tuning_path, [])
    manifest = _j(manifest_path, {}).get("files", {}) if manifest_path else {}
    incs = incidents.group(alerts) if alerts else []
    os.makedirs(out_dir, exist_ok=True)
    report_path = os.path.join(out_dir, "FINAL_REPORT.md")
    with open(report_path, "w") as fh:
        fh.write(render(alerts, incs, tuning, manifest, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")))
    zpath = os.path.join(out_dir, "submission.zip")
    skip_dirs = {"__pycache__", ".git", "venv", os.path.basename(out_dir)}
    if not include_data: skip_dirs.add("data")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(project_root):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for f in files:
                if f.endswith((".pyc",)): continue
                fp = os.path.join(root, f)
                z.write(fp, os.path.relpath(fp, project_root))
        z.write(report_path, "FINAL_REPORT.md")
    return report_path, zpath, incs

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", default="output/all_alerts.json"); ap.add_argument("--reports", default="reports")
    ap.add_argument("--tuning", default="output/tuning_results.json"); ap.add_argument("--manifest", default="output/evidence_manifest.json")
    ap.add_argument("--out", default="submission"); ap.add_argument("--include-data", action="store_true")
    a = ap.parse_args()
    rp, zp, incs = build(a.alerts, a.reports, a.tuning, a.manifest, a.out, a.include_data)
    print(f"final report -> {rp}\nsubmission zip -> {zp}\n{len(incs)} incident(s) summarised")
