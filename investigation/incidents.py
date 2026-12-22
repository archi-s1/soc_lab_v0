"""Alert triage: group related alerts into incidents and assign priority + recommended verdict.
Alerts are plain dicts (as stored in all_alerts.json)."""
from datetime import datetime

def _t(s): return datetime.fromisoformat(s)

def alert_ips(a):
    return ({a.get("src")} | set(a.get("iocs", {}).get("ip", []))) - {None, "", "unknown"}

def _gap(a, b):
    lo = max(_t(a["first_seen"]), _t(b["first_seen"])); hi = min(_t(a["last_seen"]), _t(b["last_seen"]))
    return max(0.0, (lo - hi).total_seconds())

def group(alerts, gap=900):
    """Union-find. Alerts are related when (1) a correlation alert links them, (2) an anomaly is explained by them,
    or (3) they share a source/IOC IP and are within `gap` seconds of each other."""
    byid = {a["alert_id"]: a for a in alerts}
    parent = {i: i for i in byid}
    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]; x = parent[x]
        return x
    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb: parent[rb] = ra
    for a in alerts:
        for l in a.get("extra", {}).get("linked_alerts", []) + a.get("extra", {}).get("explained_by", []):
            if l in byid: union(a["alert_id"], l)
    for i, a in enumerate(alerts):
        for b in alerts[i + 1:]:
            if alert_ips(a) & alert_ips(b) and _gap(a, b) <= gap:
                union(a["alert_id"], b["alert_id"])
    groups = {}
    for a in alerts:
        groups.setdefault(find(a["alert_id"]), []).append(a)
    incidents = []
    for g in groups.values():
        g.sort(key=lambda x: x["first_seen"])
        incidents.append(_make(g))
    incidents.sort(key=lambda i: i["start"])
    per_day = {}
    for inc in incidents:
        day = inc["start"][:10].replace("-", "")
        per_day[day] = per_day.get(day, 0) + 1
        inc["id"] = f"INC-{day}-{per_day[day]:02d}"
    return incidents

SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}

def _make(alerts):
    types = [a["alert_type"] for a in alerts]
    rule = [a for a in alerts if a["alert_type"] != "Behavioral Anomaly"]
    compromise = any("Successful Login" in t or t.startswith("Reverse Shell") or "Full Kill Chain" in t for t in types)
    beacon_high = any(a["alert_type"] == "C2 Beaconing" and a.get("extra", {}).get("confidence") == "high" for a in alerts)
    max_sev = max((SEV[a["severity"]] for a in rule), default=1)
    if compromise or beacon_high:
        pr, verdict = "P1", "True positive - compromise indicated (successful access and/or active command-and-control)"
    elif max_sev >= 3:
        pr, verdict = "P2", "True positive - attack attempt; no compromise observed in the analysed data"
    elif rule:
        pr, verdict = "P3", "Suspicious - analyst validation required"
    else:
        pr, verdict = "P4", "Unexplained anomaly - possibly benign; analyst review (threat-hunting lead)"
    sources = sorted({"auth.log" if a["alert_type"].startswith("SSH") else "packet capture" if a["alert_type"] != "Behavioral Anomaly"
                      else "baseline statistics" for a in alerts})
    if any(a.get("extra", {}).get("evidence_sources") == "network+host" for a in alerts):
        sources.append("host process telemetry")
    return {"alerts": alerts, "start": alerts[0]["first_seen"], "end": max(a["last_seen"] for a in alerts),
            "priority": pr, "verdict": verdict, "max_severity": max((a["severity"] for a in alerts), key=lambda s: SEV[s]),
            "compromise": compromise, "sources": sources,
            "confidence": "high" if len(sources) >= 3 else "medium" if len(sources) == 2 else "low"}
