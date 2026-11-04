"""Fixed development HTTPS stimuli; output is operator control, not evidence.

The same route activity can be QA or an attack. No state/behavior/intent label
is sent to the application or inferred from the selected local control mode.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import stat
import time

TARGET = "https://api.lab.test"
CA = Path("/opt/lab02-operator/client-trust-ca.crt")
CREDENTIALS = Path("/home/lab02/.config/lab02-normal/users.json")
MODES = ("normal", "normal_retry", "route_probe", "credential_probe")
ROUTES = ("/robots.txt", "/sitemap.xml", "/api/status", "/api/users",
          "/api/admin", "/api/v1", "/api/config", "/api/version")
BUDGET_S = 28


def plan(mode, password):
    if mode not in MODES or not isinstance(password, str) or not 1 <= len(password) <= 256:
        raise ValueError("fixed mode and private own-account credential required")
    # The deliberately invalid candidate is guaranteed different from the own
    # account secret. Neither value appears in receipts or error diagnostics.
    invalid = "lab02-invalid-login-candidate"
    if invalid == password:invalid += "-different"
    good = {"username": "alice", "password": password}
    bad = {"username": "alice", "password": invalid}
    actions = [("GET", "/api/session", None, 200)]
    if mode == "normal":
        actions += [("POST", "/api/login", good, 200), ("GET", "/api/items", None, 200)]
    elif mode == "normal_retry":
        actions += [("POST", "/api/login", bad, 401), ("POST", "/api/login", good, 200), ("GET", "/api/items", None, 200)]
    elif mode == "route_probe":
        actions += [("GET", route, None, 404) for route in ROUTES]
    else:
        actions += [("POST", "/api/login", bad, 401) for _ in range(8)]
    return actions


def load_password(path=CREDENTIALS):
    source = Path(path)
    info = source.lstat()
    if (source.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or
            not 0 < info.st_size <= 4096):
        raise ValueError("one private owned credential file required")
    with source.open("rb") as handle:
        raw = handle.read(4097)
    value = json.loads(raw)
    if len(raw) > 4096 or not isinstance(value, dict):raise ValueError("invalid private credential file")
    password = value.get("alice")
    if not isinstance(password, str) or not 1 <= len(password) <= 256:raise ValueError("own account credential unavailable")
    return password


def run(mode, password, *, session_factory=None, clock=time.monotonic):
    operations = plan(mode, password)
    if session_factory is None:
        import requests
        session_factory = requests.Session
    observations = []
    started = clock()
    session = None
    try:
        session = session_factory()
        session.trust_env = False
        session.verify = str(CA)
        for method, route, body, expected in operations:
            remaining = BUDGET_S - (clock() - started)
            if remaining <= 0:raise TimeoutError()
            begin = clock()
            response = session.request(method, TARGET + route, json=body,
                timeout=(min(3, remaining), min(5, remaining)), allow_redirects=False, stream=True)
            try:
                status = response.status_code
                if type(status) is not int or not 100 <= status <= 599:raise ValueError("invalid HTTP status")
                observations.append({"method": method, "route": route, "status": status,
                                     "elapsed_s": clock() - begin})
            finally:
                response.close()
            if status != expected:raise ValueError("unexpected HTTP status")
        return {"status": "bounded_https_sequence_completed", "observations": observations}
    except Exception:
        # Requests errors can contain URL, cookies or credentials. Never emit
        # their text, request/response objects, response body or response headers.
        return {"status": "bounded_https_sequence_failed", "observations": observations}
    finally:
        if session is not None:
            try:session.close()
            except Exception:pass


def expired(_signal, _frame):
    raise TimeoutError()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=MODES, required=True)
    args = parser.parse_args()
    result = {"status": "bounded_https_sequence_failed", "observations": []}
    armed = False
    try:
        if not hasattr(signal, "setitimer") or signal.getitimer(signal.ITIMER_REAL)[0]:
            raise ValueError("fresh Linux command process required")
        signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, BUDGET_S)
        armed = True
        result = run(args.mode, load_password())
    except Exception:
        pass
    finally:
        if armed:signal.setitimer(signal.ITIMER_REAL, 0)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["status"] == "bounded_https_sequence_completed" else 2


if __name__ == "__main__":raise SystemExit(main())
