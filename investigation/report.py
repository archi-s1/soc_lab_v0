"""Markdown incident report (NIST SP 800-61 oriented)."""
from datetime import datetime, timezone
from investigation.timeline import build_timeline, stage_table
from investigation import iocs as iocmod

def esc(x): return str(x).replace("|", "\\|").replace("\n", " ")
def tbl(head, rows):
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows])

def _flags(inc):
    t = [a["alert_type"] for a in inc["alerts"]]
    return {"bf": any(x.startswith("SSH Brute Force") for x in t), "login": any("Successful Login" in x for x in t),
            "scan": "Port Scan" in t, "shell": any(x.startswith("Reverse Shell") for x in t), "beacon": "C2 Beaconing" in t,
            "anom": "Behavioral Anomaly" in t, "chain": any("Full Kill Chain" in x for x in t)}

def headline(inc):
    f, parts = _flags(inc), []
    if f["scan"]: parts.append("port scan")
    if f["bf"]: parts.append("SSH brute force" + (" with successful login" if f["login"] else ""))
    if f["shell"]: parts.append("reverse shell")
    if f["beacon"]: parts.append("C2 beaconing")
    return ", ".join(parts) if parts else "unexplained behavioural anomaly"

def impact(inc):
    f, out = _flags(inc), []
    for a in inc["alerts"]:
        x = a.get("extra", {})
        if "Successful Login" in a["alert_type"]:
            out.append(f"**Account compromise:** credentials for '{x.get('compromised_account')}' were guessed after {x.get('attempts')} failed attempts; "
                       f"the source {a['src']} obtained authenticated access (confidentiality and integrity at risk).")
        elif a["alert_type"].startswith("SSH Brute Force"):
            out.append(f"Credential guessing against {', '.join(x.get('targeted_accounts', []))} ({x.get('attempts')} attempts, {x.get('attempts_per_min')}/min). "
                       "No successful login was found in the analysed log.")
        elif a["alert_type"].startswith("Reverse Shell"):
            out.append(f"**Remote command execution:** an outbound interactive session to {a['dst']}:{a['iocs']['port'][0]} lasted ~{x.get('duration_sec')}s; "
                       f"the attacker could run commands with the privileges of the account that started it (process: {x.get('process') or 'not observed'}).")
        elif a["alert_type"] == "C2 Beaconing":
            out.append(f"**Persistent control channel:** {x.get('connections')} check-ins to {a['dst']}:{a['iocs']['port'][0]} about every "
                       f"{x.get('median_interval_sec')}s (confidence {x.get('score')}/100) indicate an implant or script waiting for instructions.")
        elif a["alert_type"] == "Port Scan":
            out.append(f"Reconnaissance: {x.get('distinct_ports')} ports probed on {a['dst']}; exposed services were enumerated.")
        elif a["alert_type"] == "Behavioral Anomaly" and x.get("unexplained_metrics"):
            out.append(f"Anomalous activity not covered by any rule ({', '.join(x['unexplained_metrics'])}) - needs analyst review before it can be called benign or malicious.")
    out.append("**Limits of this assessment:** based only on the evidence files listed below; command contents of any shell session, "
               "process lineage and any lateral movement were not captured.")
    return out

def response(inc):
    f = _flags(inc)
    c, e, r = [], [], []
    if f["login"] or f["shell"] or f["beacon"]:
        c += ["Isolate the affected host from the network (or disable its network interface) once volatile data is saved.",
              "Kill the process holding the suspicious socket (see IOC table) and record its PID, parent and command line first."]
    if f["bf"] or f["scan"]:
        c.append("Block the attacking source address at the firewall; rate-limit SSH (e.g. fail2ban / `ufw limit 22`).")
    if f["shell"] or f["beacon"]:
        c.append("Block outbound traffic to the remote endpoint and port listed in the IOC table; sinkhole any suspicious domain.")
    if f["login"]:
        e += ["Reset the password of the compromised account and revoke its SSH keys and active sessions.",
              "Review the account's shell history, cron jobs, `~/.ssh/authorized_keys` and any new users/services for persistence."]
        r.append("Re-enable password authentication only if required; prefer key-based login with PasswordAuthentication disabled.")
    if f["beacon"] or f["shell"]:
        e.append("Search the host (and others) for the same destination/port and periodic connection pattern; remove the scheduled task or script responsible.")
    if f["bf"]: r.append("Enforce account lockout / MFA and monitor `auth.log` for further failures from new sources.")
    if f["anom"]: e.append("Investigate each unexplained metric (identify the process and domain behind it) and record the verdict; consider a new detection rule if malicious.")
    c = c or ["No containment needed unless review upgrades the verdict."]
    e = e or ["Verify no related activity exists on other hosts."]
    r = r or ["Return to normal monitoring; keep the baseline and detections as they are."]
    post = ["Document the timeline and lessons learned; tune detections that produced noise (see detection tuning phase).",
            "Hash and archive the evidence files; keep the chain of custody record (SHA-256 manifest)."]
    return c, e, r, post

def render(inc, manifest_status=None, manifest=None, auth_events=(), enriched=None, generated=None):
    f = _flags(inc); tl = build_timeline(inc, auth_events); st = stage_table(inc)
    ioc_rows = enriched if enriched is not None else iocmod.extract(inc, manifest)
    victims = sorted({a["dst"] for a in inc["alerts"] if a["alert_type"].startswith(("SSH", "Port"))} |
                     {a["src"] for a in inc["alerts"] if a["alert_type"].startswith(("Reverse", "C2"))})
    attackers = sorted({a["src"] for a in inc["alerts"] if a["alert_type"].startswith(("SSH", "Port"))} |
                       {a["dst"] for a in inc["alerts"] if a["alert_type"].startswith(("Reverse", "C2"))})
    accounts = sorted({u for a in inc["alerts"] for u in a.get("iocs", {}).get("usernames", [])})
    ports = sorted({p for a in inc["alerts"] for p in a.get("iocs", {}).get("port", [])})
    c, e, r, post = response(inc)
    L = [f"# Incident {inc['id']} - {headline(inc)}", "",
         f"**Priority:** {inc['priority']}  |  **Max severity:** {inc['max_severity']}  |  **Window (UTC):** {inc['start'][:19]} to {inc['end'][:19]}  |  "
         f"**Status:** draft for analyst review  |  **Generated:** {generated or datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC", "",
         "## 1. Summary", "",
         f"Between {inc['start'][:19]} and {inc['end'][:19]} UTC the lab sensors raised {len(inc['alerts'])} alert(s) for this incident: {headline(inc)}. "
         f"Attacker / remote side: {', '.join(attackers) or 'n/a'}; affected host(s): {', '.join(victims) or 'n/a'}. "
         + ("Access to the host was obtained and post-exploitation activity followed." if inc["compromise"] else
            "No successful compromise is indicated by the analysed evidence."), "",
         "## 2. Alert triage", "",
         tbl(["Item", "Value"], [["Priority", inc["priority"]], ["Recommended verdict", inc["verdict"]], ["Confidence", f"{inc['confidence']} ({', '.join(inc['sources'])})"],
                                 ["Alerts", ", ".join(a["alert_id"] for a in inc["alerts"])]]), "",
         "Analyst decision: [ ] confirmed true positive   [ ] benign / false positive   [ ] escalate", "",
         "## 3. Source and target identification", "",
         tbl(["Role", "Value"], [["Attacker / remote endpoint", ", ".join(attackers) or "n/a"], ["Victim host(s)", ", ".join(victims) or "n/a"],
                                 ["Accounts involved", ", ".join(accounts) or "n/a"], ["Ports / services", ", ".join(map(str, ports)) or "n/a"]]), "",
         "## 4. Reconstructed timeline (UTC)", "",
         tbl(["Time", "Stage", "Event", "Source"], [[t["time"].replace("T", " ")[:23], t["tactic"], t["event"], t["alert"]] for t in tl]), "",
         "## 5. Attack stages and MITRE ATT&CK mapping", "",
         tbl(["#", "Tactic", "Technique", "First seen", "Alerts"], [[i + 1, s["tactic"], s["technique"], s["first_seen"][:19].replace("T", " "), ", ".join(sorted(set(s["alerts"])))] for i, s in enumerate(st)]), "",
         "## 6. Indicators of compromise", "",
         tbl(["Type", "Value", "Role", "Scope", "Shareable"] + (["Enrichment"] if enriched is not None else []),
             [[x["type"], x["value"], x["role"], x["scope"], "yes" if x["shareable"] else "no"] + ([x.get("enrichment", "")] if enriched is not None else []) for x in ioc_rows]), "",
         "Loopback/private addresses are lab artefacts and are not shareable threat-intelligence indicators.", "",
         "## 7. Related-event correlation", ""]
    links = [f"- {a['alert_id']} ({a['alert_type']}) ties together {', '.join(a['extra'].get('linked_alerts', []))}" for a in inc["alerts"] if a.get("extra", {}).get("linked_alerts")]
    links += [f"- {a['alert_id']} anomaly: {a['extra'].get('status')}" + (f" (rule alerts: {', '.join(a['extra'].get('explained_by', []))})" if a["extra"].get("explained_by") else "")
              for a in inc["alerts"] if a["alert_type"] == "Behavioral Anomaly"]
    L += (links or ["- No cross-alert links were generated."]) + ["", "## 8. Severity and impact assessment", "",
         f"Overall severity: **{inc['max_severity']}** (priority {inc['priority']}).", ""] + [f"- {x}" for x in impact(inc)]
    L += ["", "## 9. Recommended response (NIST SP 800-61 Rev. 2)", "", "**Containment**"] + [f"- [ ] {x}" for x in c] + \
         ["", "**Eradication**"] + [f"- [ ] {x}" for x in e] + ["", "**Recovery**"] + [f"- [ ] {x}" for x in r] + \
         ["", "**Post-incident activity**"] + [f"- [ ] {x}" for x in post]
    L += ["", "## 10. Evidence integrity", ""]
    if manifest_status:
        L += [tbl(["File", "SHA-256 (first hashed)", "Status"], [[p, (manifest or {}).get(p, "")[:16] + "...", s] for p, s in manifest_status.items()])]
    else:
        L += ["No evidence manifest was supplied."]
    L += ["", "## 11. Detection details (appendix)", ""]
    for a in inc["alerts"]:
        L += [f"### {a['alert_id']} - {a['alert_type']} ({a['severity']})", "", f"- Reason: {a['reason']}", f"- {a['src']} -> {a['dst']}, {a['first_seen'][:23]} to {a['last_seen'][:23]}"] + \
             [f"- Evidence: `{esc(x)[:200]}`" for x in a.get("evidence", [])[:6]] + [""]
    return "\n".join(L) + "\n"
