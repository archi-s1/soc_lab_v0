"""alerts -> incidents -> reports + index + SHA256SUMS."""
import json, os
from investigation import incidents, iocs as iocmod, report, enrich as enrichmod
from common.evidence import sha256_file, verify_manifest

PRI = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}

def build_reports(alerts, out_dir="reports", manifest_path=None, auth_events=(), enrich=False, min_priority="P4", gap=900, generated=None, evidence_files=None):
    manifest, status = None, None
    if manifest_path and os.path.exists(manifest_path):
        with open(manifest_path) as fh: manifest = json.load(fh)["files"]
        status = verify_manifest(manifest_path)
        if evidence_files:                       # only the files used for THIS analysis, not every file ever hashed
            keep = set(evidence_files)
            manifest = {p: h for p, h in manifest.items() if p in keep}; status = {p: s_ for p, s_ in status.items() if p in keep}
    incs = [i for i in incidents.group(alerts, gap) if PRI[i["priority"]] <= PRI[min_priority]]
    os.makedirs(out_dir, exist_ok=True)
    written, sums = [], []
    for inc in incs:
        rows = None
        if enrich:
            rows = enrichmod.enrich(iocmod.extract(inc, manifest), os.path.join(out_dir, "enrichment_cache.json"))
        text = report.render(inc, status, manifest, auth_events, rows, generated)
        path = os.path.join(out_dir, f"{inc['id']}.md")
        with open(path, "w") as fh: fh.write(text)
        written.append(path); sums.append((sha256_file(path), os.path.basename(path)))
    idx = ["# Incident index", "", report.tbl(["Incident", "Priority", "Headline", "Start (UTC)", "Alerts", "Verdict"],
          [[f"[{i['id']}]({i['id']}.md)", i["priority"], report.headline(i), i["start"][:19].replace("T", " "), len(i["alerts"]), i["verdict"]]
           for i in sorted(incs, key=lambda i: (PRI[i["priority"]], i["start"]))]), ""]
    with open(os.path.join(out_dir, "INDEX.md"), "w") as fh: fh.write("\n".join(idx))
    with open(os.path.join(out_dir, "SHA256SUMS"), "w") as fh:
        fh.writelines(f"{h}  {n}\n" for h, n in sums)          # verify with: cd reports && sha256sum -c SHA256SUMS
    return incs, written
