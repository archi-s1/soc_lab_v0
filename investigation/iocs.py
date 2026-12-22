"""IOC extraction from alerts (+ evidence hashes from the manifest)."""
import ipaddress

def scope(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "n/a"
    return "loopback" if a.is_loopback else "private" if a.is_private else "global"

def extract(inc, manifest=None):
    out = {}
    def add(typ, value, role, a, sc=None):
        k = (typ, str(value), role)
        r = out.setdefault(k, {"type": typ, "value": str(value), "role": role, "scope": sc or ("n/a"),
                               "first_seen": a["first_seen"], "alerts": []})
        r["first_seen"] = min(r["first_seen"], a["first_seen"])
        if a["alert_id"] not in r["alerts"]: r["alerts"].append(a["alert_id"])
    for a in inc["alerts"]:
        t, x, io = a["alert_type"], a.get("extra", {}), a.get("iocs", {})
        if t.startswith("SSH Brute Force") or t == "Port Scan":
            add("ip", a["src"], "attack source", a, scope(a["src"]))
            if scope(a["dst"]) != "n/a": add("ip", a["dst"], "targeted host", a, scope(a["dst"]))
            for u in io.get("usernames", []): add("account", u, "targeted account", a)
            if x.get("compromised_account"): add("account", x["compromised_account"], "COMPROMISED account", a)
        elif t.startswith("Reverse Shell") or t == "C2 Beaconing":
            add("ip", a["src"], "victim host (initiator)", a, scope(a["src"]))
            for ip in io.get("ip", []): add("ip", ip, "remote endpoint (listener / C2)", a, scope(ip))
            for p in io.get("port", []): add("port", p, "remote service port", a)
            for pr in io.get("process", []): add("process", pr, "process owning the socket", a)
            for pid in io.get("pid", []): add("pid", pid, "process id", a)
        elif t == "Behavioral Anomaly":
            for ip in io.get("ip", []):
                if ip != "unknown": add("ip", ip, "host in anomalous window", a, scope(ip))
            for d in io.get("domains", []): add("domain", d, "most-queried domain in anomalous window", a, "global")
    for path, digest in (manifest or {}).items():
        out[("sha256", digest, path)] = {"type": "sha256", "value": digest, "role": f"evidence file {path}", "scope": "n/a",
                                         "first_seen": inc["start"], "alerts": []}
    rows = list(out.values())
    for r in rows:
        r["shareable"] = r["scope"] == "global"      # private/loopback values are lab artefacts, not shareable IOCs
    return sorted(rows, key=lambda r: (r["type"], r["value"]))
