"""One benign authenticated HTTPS transaction sequence; not an attack runner."""
import argparse
import json
from pathlib import Path
import stat
import time


def main():
    import requests
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credentials", required=True, help="private local users JSON; never a command-line password")
    parser.add_argument("--ca", required=True, help="verified public lab service CA PEM")
    parser.add_argument("--username", choices=("alice", "bob"), default="alice")
    args = parser.parse_args()
    source = Path(args.credentials)
    if source.is_symlink() or not source.is_file() or source.stat().st_nlink != 1:
        raise SystemExit("Expected one private regular credential file")
    if source.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise SystemExit("Credential file must be readable only by its owner")
    credentials = json.loads(source.read_text())
    password = credentials[args.username]
    session = requests.Session()
    session.trust_env = False
    session.verify = args.ca
    summary = []
    operations = [("GET", "/api/session", None),
                  ("POST", "/api/login", {"username": args.username, "password": password}),
                  ("GET", "/api/items", None)]
    for method, route, body in operations:
        started = time.monotonic()
        response = session.request(method, "https://api.lab.test" + route, json=body, timeout=8)
        summary.append({"method": method, "route": route, "status": response.status_code,
                        "elapsed_s": time.monotonic() - started})
        if response.status_code != 200:
            raise SystemExit(json.dumps({"status": "transaction_failed", "observations": summary}))
    print(json.dumps({"status": "three_https_transactions_completed", "observations": summary}, indent=2))


if __name__ == "__main__":
    main()
