"""Detection rule configuration. DEFAULTS = the rules the pipeline runs with; tuning/rules_*.json override them."""
import copy, json

DEFAULTS = {
    "name": "defaults", "baseline": None,
    "ssh":      {"threshold": 5, "window": 60, "success_horizon": 600},
    "scan":     {"port_threshold": 15, "window": 10, "allowlist": []},
    "anomaly":  {"z": 3.0, "min_metrics": 1, "high_signal": [], "min_std": {}},
    "beacon":   {"min_conn": 8, "threshold": 60, "gate": 0.5, "allow_dst": []},
    "revshell": {"threshold": 60, "allow_ports": []},
}

def load_rules(path=None):
    r = copy.deepcopy(DEFAULTS)
    if path:
        with open(path) as fh: user = json.load(fh)
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(r.get(k), dict): r[k].update(v)
            else: r[k] = v
    return r

def flatten(d, prefix=""):
    out = {}
    for k, v in d.items():
        if isinstance(v, dict) and v: out.update(flatten(v, f"{prefix}{k}."))
        else: out[f"{prefix}{k}"] = v
    return out
