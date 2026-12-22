"""SHA-256 evidence manifest so collected logs/PCAPs can be proven unmodified."""
import hashlib, json, os, sys, datetime

def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()

def build_manifest(paths, manifest_path):
    m = {"created": datetime.datetime.now().isoformat(timespec="seconds"),
         "files": {p: sha256_file(p) for p in paths}}
    with open(manifest_path, "w") as f:
        json.dump(m, f, indent=2)
    return m

def add_to_manifest(paths, manifest_path):
    """Chain-of-custody style: a file is hashed the FIRST time it is seen; later runs only verify it.
    A changed file is reported MODIFIED and its original hash is kept (never silently overwritten)."""
    m = {"created": datetime.datetime.now().isoformat(timespec="seconds"), "files": {}}
    if os.path.exists(manifest_path):
        with open(manifest_path) as fh: m = json.load(fh)
    status = {}
    for p in paths:
        d = sha256_file(p)
        if p not in m["files"]:
            m["files"][p] = d; status[p] = "NEW (hashed now)"
        else:
            status[p] = "OK" if m["files"][p] == d else "MODIFIED since first hashed"
    with open(manifest_path, "w") as f:
        json.dump(m, f, indent=2)
    return status

def verify_manifest(manifest_path):
    """Returns dict {path: 'OK' | 'MODIFIED' | 'MISSING'}."""
    with open(manifest_path) as f:
        m = json.load(f)
    result = {}
    for p, digest in m["files"].items():
        if not os.path.exists(p):
            result[p] = "MISSING"
        else:
            result[p] = "OK" if sha256_file(p) == digest else "MODIFIED"
    return result

if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "verify":
        for p, s in verify_manifest(sys.argv[2]).items():
            print(f"{s:9} {p}")
    elif len(sys.argv) >= 4 and sys.argv[1] == "create":
        build_manifest(sys.argv[3:], sys.argv[2]); print("manifest written")
    else:
        print("usage: evidence.py create <manifest.json> <files...> | verify <manifest.json>")
