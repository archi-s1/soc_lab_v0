"""Optional threat-intel enrichment through security APIs (AbuseIPDB for IPs, VirusTotal for domains).
Only GLOBAL ips/domains are ever sent out - private/loopback lab values are never looked up.
Keys come from env vars ABUSEIPDB_KEY / VT_KEY; results are cached so repeated runs make no new calls."""
import json, os, time, urllib.request

def fetch_json(url, headers, timeout=10):
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout) as r:
        return json.load(r)

def enrich(iocs, cache_path="output/enrichment_cache.json", fetch=fetch_json, abuse_key=None, vt_key=None, sleep=time.sleep):
    abuse_key = abuse_key or os.environ.get("ABUSEIPDB_KEY"); vt_key = vt_key or os.environ.get("VT_KEY")
    cache = {}
    if os.path.exists(cache_path):
        with open(cache_path) as fh: cache = json.load(fh)
    vt_calls = 0
    for i in iocs:
        i["enrichment"] = "not applicable"
        if i["type"] not in ("ip", "domain"):
            continue
        if i["type"] == "ip" and i["scope"] != "global":
            i["enrichment"] = "skipped: private/loopback address (not routable, nothing to look up)"; continue
        key, k = (f"abuseipdb:{i['value']}", abuse_key) if i["type"] == "ip" else (f"virustotal:{i['value']}", vt_key)
        if key in cache:
            i["enrichment"] = cache[key] + " (cached)"; continue
        if not k:
            i["enrichment"] = f"skipped: no {'ABUSEIPDB_KEY' if i['type'] == 'ip' else 'VT_KEY'} set"; continue
        try:
            if i["type"] == "ip":
                d = fetch(f"https://api.abuseipdb.com/api/v2/check?ipAddress={i['value']}&maxAgeInDays=90",
                          {"Key": k, "Accept": "application/json"})["data"]
                res = f"AbuseIPDB: abuse confidence {d['abuseConfidenceScore']}%, {d['totalReports']} reports, {d.get('countryCode')}, {d.get('isp')}"
            else:
                if vt_calls: sleep(16)                 # free VirusTotal tier: 4 requests/minute
                vt_calls += 1
                st = fetch(f"https://www.virustotal.com/api/v3/domains/{i['value']}", {"x-apikey": k})["data"]["attributes"]["last_analysis_stats"]
                res = f"VirusTotal: {st.get('malicious', 0)} malicious / {st.get('suspicious', 0)} suspicious / {st.get('harmless', 0)} harmless engines"
            cache[key] = res; i["enrichment"] = res
        except Exception as e:
            i["enrichment"] = f"lookup failed: {type(e).__name__}"
    os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
    with open(cache_path, "w") as fh: json.dump(cache, fh, indent=2)
    return iocs
