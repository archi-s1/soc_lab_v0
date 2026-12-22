# Final Project Report

**End-to-End SOC Investigation and Detection Engineering Lab**

Generated 2026-11-22 08:21 UTC from this run's own output - every number below is read from the actual files produced, not typed by hand.

## 1. What was built

A controlled lab reproducing four attack techniques end-to-end: generation -> telemetry -> detection rule -> SOC alert -> investigation -> IOC/ATT&CK mapping -> incident report -> detection tuning. An existing SIEM (Splunk) is used only as the investigation UI; all detection logic is custom Python, as scoped in the synopsis.

## 2. Alert summary (this run)

| Alert type | Count |
|---|---|
| SSH Brute Force | 4 |
| SSH Brute Force followed by Successful Login | 2 |
| Behavioral Anomaly | 2 |
| Port Scan | 1 |
| Reverse Shell / Suspicious Outbound Session | 1 |
| C2 Beaconing | 1 |
| Web Attack (SQL Injection + XSS) | 1 |
| Multi-Stage Attack: Recon -> Credential Access | 1 |
| Multi-Stage Attack: Full Kill Chain | 1 |

| Severity | Count |
|---|---|
| high | 7 |
| critical | 5 |
| medium | 1 |
| low | 1 |

Total alerts: **14**

## 3. MITRE ATT&CK techniques observed

| Technique | Name (tactic) |
|---|---|
| T1046 | Network Service Discovery (Discovery) |
| T1059.004 | Command and Scripting Interpreter: Unix Shell (Execution) |
| T1071 | Application Layer Protocol (Command and Control) |
| T1078 | Valid Accounts (Initial Access) |
| T1110.001 | Brute Force: Password Guessing (Credential Access) |
| T1190 | Exploit Public-Facing Application (Initial Access) |
| T1571 | Non-Standard Port (Command and Control) |

## 4. Incidents (triage)

| Incident | Priority | Alerts | Verdict |
|---|---|---|---|
| INC-20261112-01 | P2 | 2 | True positive - attack attempt; no compromise observed in the analysed data |
| INC-20261112-02 | P2 | 1 | True positive - attack attempt; no compromise observed in the analysed data |
| INC-20261115-01 | P2 | 1 | True positive - attack attempt; no compromise observed in the analysed data |
| INC-20261116-01 | P1 | 1 | True positive - compromise indicated (successful access and/or active command-and-control) |
| INC-20261117-01 | P1 | 8 | True positive - compromise indicated (successful access and/or active command-and-control) |
| INC-20261122-01 | P2 | 1 | True positive - attack attempt; no compromise observed in the analysed data |

## 5. Detection tuning result

Rule set **v1-initial** -> **v2-tuned**: alerts 24 -> 16 (33% reduction), false positives 5 -> 0 (100% reduction), precision 0.792 -> 1.0. Full breakdown: `reports/TUNING.md`.

## 6. Evidence integrity

| File | SHA-256 |
|---|---|
| data/rs_auth.log | `d33027780af6b9fcf5c05c4e0e9a51ade02a2baf4caae1fb15813cbaff7f3dfe` |
| data/rs.pcap | `674668623dd35216e157f2a016003d7110603be05ce468c781b20111b2eeb2f2` |
| data/rs_host.log | `28ac8defcc24efc24f19d1e36f2c22e2409dc0b53bf306cfd30960427fddabc7` |
| data/c2.pcap | `f3102d3b85efbe5de484e6f9dbcf36ff69f56cb92cc6a00112cb72e267cc067c` |
| data/fc_auth.log | `73315d9a3b489e39803700e832469e1044b40cb246f994ded496511373aa520d` |
| data/fc.pcap | `20660ee928829e254d3a99eb9671d5ff9f5ebb7e59005dd09bdf923a4a344b2a` |
| data/fc_host.log | `b3018be4aca227e927060cc4423c807a6415e9d4f075114aa7fc4d416e032376` |
| data/web.log | `be953c182919b2cd0e37c8a66001f8ae94d8417ead82494822f804bea851d321` |

## 7. Reproducing this result

```
python3 -m unittest discover tests
python3 run_all.py --auth-log <auth.log> --capture <capture> --hostlog <hostlog> --baseline output/baseline.json --rules tuning/rules_v2.json --report --year 2026
python3 tuning/evaluate.py --dataset tuning/dataset.json --rules tuning/rules_v1.json tuning/rules_v2.json --report reports/TUNING.md
```

See `README.md` and `DEMO.md` for the full phase-by-phase and live-demonstration instructions.
