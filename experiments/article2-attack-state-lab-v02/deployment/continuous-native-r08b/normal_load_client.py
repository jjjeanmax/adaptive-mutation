"""Fixed normal HTTPS load control. Operator records are never observations/GT.

Only the existing own account, trusted lab hostname and three ordinary routes
are used. Each block opens five new server sessions. Slow requests skip slots;
there are no catch-up bursts, redirects, automatic retries or hidden logins.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import stat
import threading
import time
import uuid

TARGET = "https://api.lab.test"
CA = Path("/opt/lab02-operator/client-trust-ca.crt")
CREDENTIALS = Path("/home/lab02/.config/lab02-corporate-cohort/users.json")
ROOT = Path("/home/lab02/.local/state/lab02-normal-load-r08b")
RATES = (5, 20, 5, 1, 1, 5, 1, 20, 20)
ROUTES = ("/api/session", "/api/items", "/api/items/1")
SESSIONS, DURATION_S = 5, 600


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _create(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def _password():
    path = CREDENTIALS; item = path.lstat()
    if (path.is_symlink() or not stat.S_ISREG(item.st_mode) or item.st_nlink != 1
            or item.st_uid != os.geteuid() or stat.S_IMODE(item.st_mode) != 0o600
            or not 0 < item.st_size <= 8192):
        raise ValueError("protected existing credential file required")
    for parent in path.parents:
        info = parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
            raise ValueError("protected credential ancestor required")
    value = json.loads(path.read_bytes())
    expected = {r + "_" + p for p in ("tr", "va", "te") for r in ("emp", "qa")}
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("existing own-account inventory required")
    password = value["emp_tr"]
    if not isinstance(password, str) or not 1 <= len(password) <= 256:
        raise ValueError("own credential unavailable")
    return password


class Journal:
    def __init__(self, path):
        self.stream = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")
        self.lock = threading.Lock(); self.count = 0; self.since_sync = 0; self.last_sync = time.monotonic()
        self.digest = hashlib.sha256(); self.counts = Counter()

    def record(self, value):
        raw = _canonical(value) + b"\n"
        with self.lock:
            self.stream.write(raw); self.stream.flush(); self.digest.update(raw)
            self.count += 1; self.since_sync += 1
            self.counts[(value.get("phase"), value.get("result"), value.get("status"))] += 1
            if self.since_sync >= 32 or time.monotonic() - self.last_sync >= 1:
                os.fsync(self.stream.fileno()); self.since_sync = 0; self.last_sync = time.monotonic()

    def close(self):
        self.stream.flush(); os.fsync(self.stream.fileno()); self.stream.close()
        return {"rows": self.count, "sha256": self.digest.hexdigest(), "counts": [
            {"phase": key[0], "result": key[1], "status": key[2], "count": count}
            for key, count in sorted(self.counts.items(), key=lambda kv: repr(kv[0]))]}


def _request(session, method, route, journal, *, block, browser, phase, slot=None, due=None, body=None):
    before_ns, before_epoch = time.monotonic_ns(), time.time()
    status, result, error = None, "transport_failure", None
    try:
        response = session.request(method, TARGET + route, json=body, timeout=(2, 3), allow_redirects=False, stream=True)
        try:
            status = int(response.status_code)
            size = 0
            for chunk in response.iter_content(8192):
                size += len(chunk)
                if size > 262144: raise ValueError("response body exceeds fixed ordinary response bound")
            result = "response"
        finally:
            response.close()
    except Exception as exc:
        # Exception messages may contain URLs, response bodies or credentials.
        error = type(exc).__name__
    row = {"kind": "operator_control_not_observation", "block": block, "browser": browser,
           "phase": phase, "method": method, "route": route, "slot": slot,
           "scheduled_monotonic_ns": None if due is None else round(due * 1e9),
           "send_monotonic_ns": before_ns, "return_monotonic_ns": time.monotonic_ns(),
           "send_epoch": before_epoch, "return_epoch": time.time(), "result": result,
           "status": status, "error_type": error}
    journal.record(row)
    return result == "response", status


def _gate(run, block, timeout_s=120):
    nonce = secrets.token_hex(16)
    _create(run / ("ready-%02d.json" % block), _canonical({"block": block, "nonce": nonce,
        "status": "five_actual_logins_completed", "kind": "operator_control_not_observation"}))
    deadline = time.monotonic() + timeout_s
    path = run / ("continue-%02d.json" % block)
    while time.monotonic() < deadline:
        if path.exists():
            item = path.lstat()
            if (path.is_symlink() or not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                    or stat.S_IMODE(item.st_mode) != 0o600 or not 0 < item.st_size < 1024):
                raise ValueError("invalid acquisition continuation")
            if json.loads(path.read_bytes()) != {"block": block, "nonce": nonce}:
                raise ValueError("wrong acquisition continuation")
            return
        time.sleep(.1)
    raise TimeoutError("authentication acquisition barrier expired")


def _run_browser(browser, total, rate, start, finish, session, journal, block):
    """One in-flight request; elapsed busy slots are dropped, never caught up."""
    previous_return = None
    for slot in range(browser, total, SESSIONS):
        due = start + slot / rate
        busy = previous_return is not None and due < previous_return
        delay = due - time.monotonic()
        if delay > 0: time.sleep(delay)
        now = time.monotonic()
        if busy or now >= finish or now - due >= SESSIONS / rate:
            journal.record({"kind": "operator_control_not_observation", "block": block,
                "browser": browser, "phase": "measurement", "slot": slot,
                "scheduled_monotonic_ns": round(due * 1e9), "checked_monotonic_ns": time.monotonic_ns(),
                "result": "skipped_busy_slot" if busy else "skipped_late_slot", "status": None})
            continue
        _request(session, "GET", ROUTES[(slot // SESSIONS + browser) % len(ROUTES)],
            journal, block=block, browser=browser, phase="measurement", slot=slot, due=due)
        previous_return = time.monotonic()


def run_block(run, journal, block, rate, password, *, duration_s=DURATION_S, session_factory=None, gate=_gate):
    if rate not in (1, 5, 20) or not 0 < duration_s <= DURATION_S:
        raise ValueError("fixed normal rates and bounded duration required")
    if session_factory is None:
        import requests
        session_factory = requests.Session
    sessions = []
    try:
        for browser in range(SESSIONS):
            session = session_factory(); sessions.append(session)
            session.trust_env = False; session.verify = str(CA)
            # requests defaults to zero retries; set explicitly for this study.
            if hasattr(session, "mount"):
                from requests.adapters import HTTPAdapter
                session.mount("https://", HTTPAdapter(max_retries=0, pool_connections=1, pool_maxsize=1, pool_block=True))
            for method, route, body in (("GET", "/api/session", None),
                    ("POST", "/api/login", {"username": "emp_tr", "password": password}),
                    ("GET", "/api/items", None)):
                ok, status = _request(session, method, route, journal, block=block, browser=browser, phase="warmup", body=body)
                if not ok or status != 200: raise RuntimeError("ordinary own-account authentication failed")
        gate(run, block)
        start = time.monotonic() + .5
        finish = start + duration_s
        total = math.floor(rate * duration_s)
        failures = []
        def worker(browser):
            try:
                _run_browser(browser, total, rate, start, finish, sessions[browser], journal, block)
            except Exception as exc:
                failures.append(type(exc).__name__)
        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(SESSIONS)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(max(0, finish + 10 - time.monotonic()))
        if any(t.is_alive() for t in threads) or failures: raise RuntimeError("bounded worker completion failed")
        remaining = finish - time.monotonic()
        if remaining > 0: time.sleep(remaining)
        result = {"block": block, "target_requests_per_second": rate, "nominal_slots": total,
                  "start_monotonic_ns": round(start * 1e9), "finish_monotonic_ns": round(finish * 1e9),
                  "completed_monotonic_ns": time.monotonic_ns(), "duration_seconds": duration_s,
                  "actual_sessions_opened": SESSIONS, "kind": "operator_control_not_observation"}
        _create(run / ("completed-%02d.json" % block), _canonical(result))
        return result
    finally:
        for session in sessions:
            try: session.close()
            except Exception: pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--readiness-only", action="store_true", help="Separate 30s acquisition readiness; never replace a measured block")
    args = parser.parse_args()
    if str(uuid.UUID(args.run_id)) != args.run_id: raise ValueError("canonical new run UUID required")
    if os.geteuid() != 1000: raise ValueError("existing USERS account required")
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    for parent in (ROOT,) + tuple(ROOT.parents):
        info = parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, 1000) or info.st_mode & 0o022:
            raise ValueError("protected control output ancestors required")
    run = ROOT / args.run_id; run.mkdir(mode=0o700)
    journal = Journal(run / "requests.jsonl")
    outcome, error, blocks = "failed", None, []
    try:
        password = _password()
        rates = (1,) if args.readiness_only else RATES
        for block, rate in enumerate(rates, 1):
            blocks.append(run_block(run, journal, block, rate, password, duration_s=30 if args.readiness_only else DURATION_S))
        outcome = "completed"
    except Exception as exc:
        error = type(exc).__name__
    report = {"kind": "operator_control_not_observation", "status": outcome, "error_type": error,
              "readiness_only": args.readiness_only, "blocks": blocks, "request_journal": journal.close(),
              "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "credential_or_cookie_in_output": False, "ground_truth_or_native_evidence": False}
    _create(run / "result.json", _canonical(report))
    print(json.dumps({"status": outcome, "run_id": args.run_id, "readiness_only": args.readiness_only}), flush=True)
    return 0 if outcome == "completed" else 2


if __name__ == "__main__": raise SystemExit(main())
