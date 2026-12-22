# SOC Detection & Investigation Lab

A Python-based, offline security operations center (SOC) lab that turns saved authentication, network, host, and web telemetry into explainable alerts and Markdown incident reports. It is designed for safe, authorized lab environments and for demonstrating detection engineering, investigation workflow, evidence integrity, and rule tuning.

> This is an educational detection and analysis project, not a production SIEM, EDR, or automated-response platform. Use the live simulation tools only against systems and networks you own or are explicitly authorized to test.

## What it does

- Detects SSH password-guessing bursts and a possible successful login that follows them.
- Detects TCP port scans from packet captures or flow-style input.
- Scores reverse-shell-like sessions using TCP and optional host-socket telemetry.
- Identifies periodic C2-like beaconing based on connection timing and size patterns.
- Flags SQL injection- and XSS-style requests in the included lab web-log format.
- Builds a benign baseline, surfaces behavioral anomalies, and correlates related alerts into multi-stage attack narratives.
- Produces SHA-256 evidence manifests, incident reports, IOC tables, MITRE ATT&CK mappings, and rule-tuning results.
- Optionally exports alert JSON to Splunk HTTP Event Collector for searching and visualization. Detection and correlation remain in Python.

## Architecture

```text
Saved logs / packet captures / host telemetry / web logs
                         |
                         v
      Python detectors + baseline analysis + correlation
                         |
                         v
       Alert JSON + SHA-256 evidence manifest
                         |
                         v
        Incident reports, IOC extraction, tuning results
                         |
                         +--> Optional Splunk HEC export
```

## Requirements

- Python 3.10 or newer (the lab was validated with Python 3.12).
- No third-party packages are required for the core pipeline or test suite.
- [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) is required when reading binary `.pcap` / `.pcapng` captures. CSV and flow-text fixtures can be used without it.
- Flask is only needed to run the optional deliberately vulnerable web-app fixture in `tools/webapp_vuln.py`.
- Splunk is optional; see [SPLUNK.md](SPLUNK.md) for HEC setup and searches.

## Quick start

Clone the repository and run the regression suite:

```bash
git clone https://github.com/<your-username>/soc-detection-lab.git
cd soc-detection-lab
python -m unittest discover tests
```

Run an individual detector against a generated, safe SSH fixture:

```bash
python tools/gen_sample_authlog.py
python detectors/ssh_bruteforce.py data/sample_auth.log --year 2026
```

Run the integrated pipeline on your authorized telemetry:

```bash
python run_all.py \
  --auth-log data/<auth-log> \
  --capture data/<capture.pcap> \
  --hostlog data/<host-log> \
  --baseline output/baseline.json \
  --year 2026 \
  --report
```

Inputs are optional according to the detector being run. For example, `--auth-log` enables SSH analysis, while `--capture` enables network-based detection. The command writes alerts to `output/all_alerts.json`, hashes supplied evidence in `output/evidence_manifest.json`, and, with `--report`, creates incident reports in `reports/`.

## Detection coverage

| Area | Primary input | Output |
| --- | --- | --- |
| SSH password guessing | Linux/OpenSSH auth log | Burst and post-login alert |
| Service discovery | PCAP, CSV, or flow data | Port-scan alert |
| Interactive outbound session | PCAP plus optional `ss` snapshots | Reverse-shell score and alert |
| Periodic callback traffic | PCAP | C2 beaconing score and alert |
| Behavioral anomalies | Baseline plus capture/auth data | Explainable anomalous windows |
| Web attack patterns | Lab web access log | SQLi/XSS-style request alert |
| Multi-stage activity | Combined alert timeline | Correlated critical attack narrative |

## Common workflows

Build a baseline and compare it with a capture:

```bash
python analysis/baseline.py build --capture data/normal.pcap --auth-log data/normal_auth.log --year 2026
python analysis/baseline.py compare --capture data/attack.pcap --auth-log data/attack_auth.log --baseline output/baseline.json --year 2026
```

Evaluate and tune rule profiles:

```bash
python tuning/evaluate.py --dataset tuning/dataset.json \
  --rules tuning/rules_v1.json tuning/rules_v2.json \
  --report reports/TUNING.md
```

Verify evidence and report integrity:

```bash
python common/evidence.py verify output/evidence_manifest.json
cd reports && sha256sum -c SHA256SUMS
```

The complete isolated demonstration procedure is in [DEMO.md](DEMO.md). Detailed implementation notes, limitations, and rule behavior are in [PROJECT_DOCUMENTATION.md](PROJECT_DOCUMENTATION.md).

## Repository layout

```text
analysis/        Baseline modeling and anomaly analysis
common/          Alert schema, rules, and evidence hashing
detectors/       SSH, scan, reverse shell, C2, and web detectors
investigation/   Correlation, timelines, IOC extraction, and report generation
tuning/          Detection profiles, labels, and evaluator
tools/           Lab-only collectors, simulators, fixture generators, Splunk exporter
tests/           Unit and regression tests
data/            Sample and locally collected input evidence
output/          Generated alert JSON, baselines, and manifests (ignored)
reports/         Generated incident and tuning reports
```

## Security and data handling

- Never commit API keys, Splunk HEC tokens, passwords, private keys, real customer logs, or packet captures containing sensitive data.
- API credentials for optional enrichment are read from `ABUSEIPDB_KEY` and `VT_KEY` environment variables. Keep them in an untracked local `.env` file or your secret manager; do not place them in source code or command history.
- Pass a Splunk HEC token interactively or via your secure CI/CD secret store. Do not save it in project configuration.
- `.gitignore` excludes environment files, key/certificate containers, common credential directories, captures, logs, generated output, and local caches. Ignore rules cannot protect a secret that has already been committed—rotate it and remove it from Git history if that happens.
- The included traffic generators and vulnerable fixture are for an isolated loopback/private lab only. They are not hardened services.

## Optional Splunk export

After creating `output/all_alerts.json`, you can preview the payload without sending data:

```bash
python tools/splunk_forward.py --alerts output/all_alerts.json --dry-run
```

For live HEC configuration and example SPL searches, see [SPLUNK.md](SPLUNK.md).

## Limitations

The project analyzes finite, saved evidence and uses rule-based and heuristic detections. It does not provide continuous ingestion, automated remediation, production hardening, or independently validated detection performance. Review findings and evidence before taking operational action.

## License

No license file is currently included. Add an appropriate license before redistributing the repository.
