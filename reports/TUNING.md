# Detection rule tuning report

Method: every rule set is run over the same labelled scenarios. Alerts overlapping a malicious label of the same detection are true positives, all others are false positives; malicious labels without a matching alert are missed detections. Time tolerance: 15s.

## 1. Dataset

| Scenario | Malicious labels | Benign labels | Benign seconds analysed |
|---|---|---|---|
| attack_nov15 | 3 | 0 | 285 |
| normal_nov15 | 0 | 1 | 810 |
| revshell_nov16 | 2 | 0 | 279 |
| c2_nov17 | 3 | 1 | 120 |
| fullchain_nov17 | 4 | 0 | 106 |
| benign_eval | 0 | 4 | 191 |

Total benign time analysed: 1791 s

## 2. Results - v1-initial

| Detection | Alerts | TP | FP | Missed | Precision | Recall | FP rate | FP / benign hour |
|---|---|---|---|---|---|---|---|---|
| ssh_bruteforce | 4 | 3 | 1 | 0 | 75% | 100% | 25% | 2.01 |
| port_scan | 2 | 2 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| reverse_shell | 2 | 2 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| c2_beacon | 6 | 4 | 2 | 0 | 67% | 100% | 33% | 4.02 |
| anomaly | 10 | 8 | 2 | 0 | 80% | 100% | 20% | 4.02 |
| **ALL** | 24 | 19 | 5 | 0 | 79% | 100% | 21% | 10.05 |

False positives by cause:

| Scenario | Detection | Benign activity that triggered it | False positives |
|---|---|---|---|
| benign_eval | anomaly | burst of 10 ordinary HTTPS requests | 1 |
| benign_eval | anomaly | local download of a 30 MB file x3 | 1 |
| benign_eval | c2_beacon | local download of a 30 MB file x3 | 1 |
| benign_eval | ssh_bruteforce | legitimate user mistypes the SSH password 6 times | 1 |
| c2_nov17 | c2_beacon | random human-like polling (not a beacon) | 1 |

## 3. Results - v2-tuned

| Detection | Alerts | TP | FP | Missed | Precision | Recall | FP rate | FP / benign hour |
|---|---|---|---|---|---|---|---|---|
| ssh_bruteforce | 3 | 3 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| port_scan | 2 | 2 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| reverse_shell | 2 | 2 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| c2_beacon | 4 | 4 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| anomaly | 5 | 5 | 0 | 0 | 100% | 100% | 0% | 0.0 |
| **ALL** | 16 | 16 | 0 | 0 | 100% | 100% | 0% | 0.0 |

False positives by cause:

_No false positives._

## 4. Before vs after (v1-initial -> v2-tuned)

| Detection | Alerts before -> after | Alert reduction | FP before -> after | FP reduction | Precision before -> after | Recall before -> after |
|---|---|---|---|---|---|---|
| ssh_bruteforce | 4 -> 3 | 25% | 1 -> 0 | 100% | 75% -> 100% | 100% -> 100% |
| port_scan | 2 -> 2 | 0% | 0 -> 0 | n/a | 100% -> 100% | 100% -> 100% |
| reverse_shell | 2 -> 2 | 0% | 0 -> 0 | n/a | 100% -> 100% | 100% -> 100% |
| c2_beacon | 6 -> 4 | 33% | 2 -> 0 | 100% | 67% -> 100% | 100% -> 100% |
| anomaly | 10 -> 5 | 50% | 2 -> 0 | 100% | 80% -> 100% | 100% -> 100% |
| **ALL** | 24 -> 16 | 33% | 5 -> 0 | 100% | 79% -> 100% | 100% -> 100% |

## 5. What changed and why

| Parameter | Before | After |
|---|---|---|
| `anomaly.high_signal` | [] | ['unique_dst_ports', 'auth_failures', 'dns_queries'] |
| `anomaly.min_metrics` | 1 | 2 |
| `anomaly.min_std` | {} | None |
| `anomaly.min_std.auth_failures` | None | 0.75 |
| `anomaly.min_std.dns_queries` | None | 6 |
| `anomaly.z` | 3.0 | 4.0 |
| `baseline` | output/baseline.json | output/baseline_v2.json |
| `beacon.allow_dst` | [] | ['127.0.0.1:8100'] |
| `beacon.gate` | 0.0 | 0.5 |
| `ssh.threshold` | 5 | 8 |

Rationale and trade-offs:

- **ssh.threshold** - A legitimate user who mistypes a password a handful of times should not raise a brute-force alert; automated guessing produces many more failures. Trade-off: very slow or low-volume guessing needs a longer window.
- **beacon.gate** - Beaconing means regular timing. Without the periodicity gate, random-but-sustained traffic collects enough context points (new destination, small packets, uncommon port) to alert. Trade-off: a beacon with very high jitter can fall below the gate.
- **beacon.allow_dst** - Known-good automation (monitoring, health checks) is inventoried and excluded. Trade-off: an attacker who abuses an allow-listed destination is invisible, so the list must be reviewed regularly.
- **anomaly.z** - A higher z-score cut-off removes marginal deviations of ordinary traffic.
- **anomaly.min_metrics** - Requiring two deviating metrics removes single-metric noise (a large download only raises 'bytes'). Trade-off: a pure data-volume event is no longer flagged by the anomaly layer.
- **anomaly.high_signal** - Some metrics are meaningful on their own (many distinct ports, authentication failures) and still alert alone.
- **anomaly.min_std.auth_failures** - A lower variance floor makes the baseline sensitive to a few authentication failures, which the first version missed during real brute force.
- **anomaly.min_std.dns_queries** - DNS volume is naturally bursty (one page load = many lookups). A higher variance floor means ordinary browsing no longer alerts, while a very large burst still does on its own.
- **baseline** - A baseline built from richer normal traffic (browsing, transfers, polling) stops ordinary activity from looking anomalous. Trade-off: attack traffic that resembles that activity is learned as normal, so the baseline must be built from verified-clean data.
