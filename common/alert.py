"""Common alert schema + MITRE ATT&CK mapping (Phase 0)."""
from dataclasses import dataclass, field, asdict
import json, itertools

MITRE = {
    "ssh_bruteforce":   {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
    "ssh_compromise":   {"id": "T1078",     "name": "Valid Accounts", "tactic": "Initial Access"},
    "port_scan":        {"id": "T1046",     "name": "Network Service Discovery", "tactic": "Discovery"},
    "reverse_shell":    {"id": "T1059.004", "name": "Command and Scripting Interpreter: Unix Shell", "tactic": "Execution"},
    "nonstd_port":      {"id": "T1571",     "name": "Non-Standard Port", "tactic": "Command and Control"},
    "dns_anomaly":      {"id": "T1071.004", "name": "Application Layer Protocol: DNS", "tactic": "Command and Control"},
    "c2_beacon":        {"id": "T1071",     "name": "Application Layer Protocol", "tactic": "Command and Control"},
}
_counter = itertools.count(1)

@dataclass
class Alert:
    alert_type: str
    severity: str            # low | medium | high | critical
    src: str
    dst: str
    first_seen: str
    last_seen: str
    reason: str
    evidence: list = field(default_factory=list)
    iocs: dict = field(default_factory=dict)
    mitre: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    alert_id: str = field(default_factory=lambda: f"ALR-{next(_counter):04d}")

    def to_dict(self):
        return asdict(self)

def save_alerts(alerts, path):
    with open(path, "w") as f:
        json.dump([a.to_dict() for a in alerts], f, indent=2)
