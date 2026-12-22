"""Timeline reconstruction + attack-stage table for one incident."""
def build_timeline(inc, auth_events=()):
    ev = []
    def add(t, tactic, text, aid): ev.append({"time": t, "tactic": tactic, "event": text, "alert": aid})
    for a in inc["alerts"]:
        x, t, i = a.get("extra", {}), a["alert_type"], a["alert_id"]
        tac = (a.get("mitre") or [{}])[0].get("tactic", "-")
        if t.startswith("SSH Brute Force"):
            add(a["first_seen"], "Credential Access", f"Brute force begins: {x.get('attempts')} failed SSH logins from {a['src']} "
                f"against account(s) {', '.join(x.get('targeted_accounts', []))}", i)
            add(a["last_seen"], "Credential Access", "Last failed login of the burst", i)
            if x.get("login_time"):
                add(x["login_time"], "Initial Access", f"SUCCESSFUL login as '{x.get('compromised_account')}' from {a['src']} (valid account)", i)
        elif t == "Port Scan":
            add(a["first_seen"], "Discovery", f"Port scan begins: {a['src']} probes {x.get('distinct_ports')} ports on {a['dst']} ({x.get('ports_per_sec')} ports/s)", i)
            add(a["last_seen"], "Discovery", "Port scan ends", i)
        elif t.startswith("Reverse Shell"):
            if x.get("host_first_seen"):
                add(x["host_first_seen"], "Execution", f"Process '{x.get('process')}' observed holding a socket to {a['dst']}:{a['iocs']['port'][0]}", i)
            add(a["first_seen"], "Execution", f"Outbound session {a['src']}:{x.get('client_port')} -> {a['dst']}:{a['iocs']['port'][0]} "
                f"opened (risk score {x.get('risk_score')}/100)", i)
            add(a["last_seen"], "Execution", f"Session closed after ~{x.get('duration_sec')}s ({x.get('out_bytes')}B out / {x.get('in_bytes')}B in)", i)
        elif t == "C2 Beaconing":
            add(a["first_seen"], "Command and Control", f"First beacon {a['src']} -> {a['dst']}:{a['iocs']['port'][0]} "
                f"(~every {x.get('median_interval_sec')}s, confidence {x.get('score')}/100)", i)
            add(a["last_seen"], "Command and Control", f"Last beacon of {x.get('connections')} observed", i)
        elif t == "Behavioral Anomaly":
            add(a["first_seen"], "Anomaly", f"Behavioural anomaly ({x.get('status')}): {a['reason'].split(': ', 1)[-1]}", i)
    if auth_events:
        lo, hi = inc["start"], inc["end"]
        from datetime import datetime, timedelta
        s, e = datetime.fromisoformat(lo) - timedelta(seconds=60), datetime.fromisoformat(hi) + timedelta(seconds=60)
        for u in auth_events:
            if u["kind"] == "ok" and s <= u["time"] <= e:
                add(u["time"].isoformat(), "Initial Access", f"auth.log: accepted login as '{u['user']}' from {u['ip']}", "auth.log")
    seen, out = set(), []
    for e in sorted(ev, key=lambda x: x["time"]):
        k = (e["time"][:19], e["event"])
        if k not in seen:
            seen.add(k); out.append(e)
    return out

def stage_table(inc):
    rows = {}
    for a in inc["alerts"]:
        if "Multi-Stage" in a["alert_type"]:
            continue                                  # correlation alerts summarise others; they are not sightings
        for m in a.get("mitre", []):
            r = rows.setdefault(m["id"], {"tactic": m["tactic"], "technique": f"{m['id']} {m['name']}",
                                          "first_seen": a["first_seen"], "alerts": []})
            r["first_seen"] = min(r["first_seen"], a["first_seen"]); r["alerts"].append(a["alert_id"])
    return sorted(rows.values(), key=lambda r: r["first_seen"])
