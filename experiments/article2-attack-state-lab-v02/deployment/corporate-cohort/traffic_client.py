"""Bounded lab HTTPS activity, with a real capture barrier after authentication.

These are operator stimuli, not observations or state labels. The same fixed
probe is used with different independently issued permissions; no authorization
flag, role, case or expected state is transmitted to the application.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import select
import signal
import stat
import sys
import time

TARGET = "https://api.lab.test"
CA = Path("/opt/lab02-operator/client-trust-ca.crt")
CREDENTIALS = Path("/home/lab02/.config/lab02-corporate-cohort/users.json")
PRINCIPALS = tuple(role+"_"+part for part in ("tr", "va", "te") for role in ("emp", "qa"))
ACTIONS = ("normal", "normal_retry", "route_probe", "credential_probe")
ROUTES = ("/robots.txt", "/sitemap.xml", "/api/status", "/api/users",
          "/api/admin", "/api/v1", "/api/config", "/api/version")
TOTAL_BUDGET_S, BARRIER_BUDGET_S = 48, 20


def plan(principal, action, password):
    if principal not in PRINCIPALS or action not in ACTIONS or not isinstance(password, str) or not 1 <= len(password) <= 256:
        raise ValueError("fixed principal/action and private own-account password required")
    invalid = "lab02-invalid-login-candidate"
    if invalid == password:invalid += "-different"
    good = {"username": principal, "password": password}
    bad = {"username": principal, "password": invalid}
    warmup = [("GET", "/api/session", None, 200)]
    if action == "normal_retry":warmup += [("POST", "/api/login", bad, 401)]
    warmup += [("POST", "/api/login", good, 200), ("GET", "/api/items", None, 200)]
    probes = ([("GET", route, None, 404) for route in ROUTES] if action == "route_probe" else
              [("POST", "/api/login", bad, 401) for _ in range(8)] if action == "credential_probe" else [])
    return warmup, probes


def load_password(principal, path=CREDENTIALS):
    if principal not in PRINCIPALS:raise ValueError("fixed principal required")
    path = Path(path);info = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= 8192):
        raise ValueError("one private owned credential file required")
    for parent in path.parents:
        item = parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(item.st_mode) or item.st_uid not in {0, os.geteuid()} or item.st_mode & 0o022:
            raise ValueError("protected credential ancestors required")
    value = json.loads(path.read_bytes())
    if not isinstance(value, dict) or set(value) != set(PRINCIPALS):raise ValueError("fixed cohort credential inventory required")
    password = value[principal]
    if not isinstance(password, str) or not 1 <= len(password) <= 256:raise ValueError("private credential unavailable")
    return password


def terminal_barrier(controls):
    nonce = secrets.token_hex(16)
    print(json.dumps({"kind": "operator_control_not_observation", "status": "authenticated_phase_ready",
                      "continuation": nonce, "observations": controls}, separators=(",", ":")), flush=True)
    readable, _, _ = select.select([sys.stdin], [], [], BARRIER_BUDGET_S)
    if not readable:raise TimeoutError()
    response = sys.stdin.readline(96)
    if response != "CONTINUE "+nonce+"\n":raise ValueError("fixed continuation required")


def run(principal, action, password, *, session_factory=None, clock=time.monotonic, barrier=terminal_barrier):
    warmup, probes = plan(principal, action, password)
    if session_factory is None:
        import requests
        session_factory = requests.Session
    observations, session, started = [], None, clock()
    try:
        session = session_factory();session.trust_env = False;session.verify = str(CA)
        def execute(operations):
            for method, route, body, expected in operations:
                remaining = TOTAL_BUDGET_S-(clock()-started)
                if remaining <= 0:raise TimeoutError()
                begin = clock()
                response = session.request(method, TARGET+route, json=body,
                    timeout=(min(3, remaining), min(5, remaining)), allow_redirects=False, stream=True)
                try:
                    status = response.status_code
                    if type(status) is not int or not 100 <= status <= 599:raise ValueError("invalid HTTP status")
                    observations.append({"method": method, "route": route, "status": status, "elapsed_s": clock()-begin})
                finally:response.close()
                if status != expected:raise ValueError("unexpected HTTP status")
        execute(warmup)
        if probes:
            # The SAME live Session and server cookie survive acquisition.
            # The operator must actually acquire the warmup prefix before
            # continuing. No synthetic receipt or future binding is inserted.
            barrier([dict(row) for row in observations])
            execute(probes)
        return {"kind": "operator_control_not_observation", "status": "bounded_https_sequence_completed",
                "observations": observations, "native_evidence": False}
    except Exception:
        return {"kind": "operator_control_not_observation", "status": "bounded_https_sequence_failed",
                "observations": observations, "native_evidence": False}
    finally:
        if session is not None:
            try:session.close()
            except Exception:pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--principal", choices=PRINCIPALS, required=True)
    parser.add_argument("--action", choices=ACTIONS, required=True)
    args = parser.parse_args()
    result = {"kind": "operator_control_not_observation", "status": "bounded_https_sequence_failed", "observations": []}
    armed = False
    try:
        if not hasattr(signal, "setitimer") or signal.getitimer(signal.ITIMER_REAL)[0]:raise ValueError("fresh Linux process required")
        def expired(_signal, _frame):raise TimeoutError()
        signal.signal(signal.SIGALRM, expired);signal.setitimer(signal.ITIMER_REAL, TOTAL_BUDGET_S);armed = True
        result = run(args.principal, args.action, load_password(args.principal))
    except Exception:pass
    finally:
        if armed:signal.setitimer(signal.ITIMER_REAL, 0)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["status"] == "bounded_https_sequence_completed" else 2


if __name__ == "__main__":raise SystemExit(main())
