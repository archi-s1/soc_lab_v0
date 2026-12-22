# Splunk setup and example searches (optional investigation UI)

Splunk is used ONLY as the investigation/log-analysis UI. All detection logic, scoring and correlation
stay in Python (`run_all.py`); this just ships that output into Splunk so it can be searched and charted.

## Setup
1. Install Splunk Free (https://www.splunk.com/en_us/download/splunk-enterprise.html) on the victim VM or
   your analysis machine. The free license is enough for this lab.
2. Settings -> Data inputs -> HTTP Event Collector -> Global Settings -> enable; New Token -> name it `soclab`,
   note the token value, default index `main` or create `soclab`.
3. Forward the alerts produced by `run_all.py`:
   ```
   python3 tools/splunk_forward.py --alerts output/all_alerts.json --token <TOKEN> --index soclab
   ```
   Without Splunk available, use `--dry-run` to see exactly what would be sent (useful for grading/demo
   if Splunk cannot be installed in the lab).
4. Optionally also forward the raw evidence for raw-log searches in Splunk:
   - auth.log: index it as a file monitor input (Settings -> Data inputs -> Files & directories) pointed at
     `data/*_auth.log`, sourcetype `linux_secure`.
   - Or forward it as events the same way: treat each parsed line as one HEC event (adapt `splunk_forward.py`).

## Example searches (SPL)
```
index=soclab | stats count by alert_type, severity
index=soclab severity=critical | table _time alert_type src dst reason
index=soclab alert_type="SSH Brute Force*" | timechart span=1m count by severity
index=soclab alert_type="C2 Beaconing" | table _time src dst extra.score extra.median_interval_sec
index=soclab "Multi-Stage*" | table _time reason extra.linked_alerts
index=soclab | stats values(alert_type) as stages by extra.linked_alerts
```

## Example dashboard panels
- Alerts over time (timechart by severity)
- Top source IPs by alert count (top src)
- MITRE ATT&CK tactics observed (stats count by mitre{}.tactic)
- Incident priority breakdown (pulled from `reports/INDEX.md`, or forward incident JSON the same way)
