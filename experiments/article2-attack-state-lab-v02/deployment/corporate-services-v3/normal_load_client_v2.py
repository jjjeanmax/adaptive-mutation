"""Versioned normal client with a private, complete-line correlation ledger.

The unchanged r08b scheduler supplies five browsers and fixed pacing. A new
root-pinned enrollment selects one existing own account. No credentials,
cookies, arbitrary headers, or body payloads enter the ledger. Client claims
need independent root PID/FD custody, clock capsules and protected API joins.
This module does not declare sessions benign or create model observations.
The client enrollment's producer_enrollment_canonical_sha256 excludes the
producer metadata LF; independent root capture separately pins raw bytes as
producer_enrollment_raw_sha256. Neither digest proves client receipt by itself.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import threading
import time
import types
import uuid

import request_response_correlation_v3 as correlation

REVISION = "normal-client-correlated-response-v2"
KIND = "private_normal_client_correlation_ledger_v2"
FROZEN_SCHEDULER_SHA256 = "eb073b0458c235328b0c6cea3485fad3ef7103492469f6d8aa21bc271b2faf9c"
ROOT = Path("/home/lab02/.local/state/lab02-normal-load-v2")
CA = Path("/opt/lab02-operator/client-trust-ca.crt")
TARGET = "https://api.lab.test"
CREDENTIAL_ROOT = Path("/home/lab02/.config/lab02-corporate-cohort-v3")
ROUTES = {"/api/session", "/api/login", "/api/items", "/api/items/1"}
REQUEST_FIELDS = {"kind", "block", "browser", "phase", "slot", "method", "route", "scheduled_monotonic_ns",
    "invoke_wall_ns", "invoke_monotonic_ns", "response_headers_callback_wall_ns", "response_headers_callback_monotonic_ns",
    "response_headers_return_wall_ns", "response_headers_return_monotonic_ns", "body_complete_wall_ns",
    "body_complete_monotonic_ns", "return_wall_ns", "return_monotonic_ns", "transport_result", "status",
    "response_byte_count", "error_type", "response_claim", "response_claim_parse", "request_completion"}
SKIP_FIELDS = {"kind", "block", "browser", "phase", "slot", "scheduled_monotonic_ns", "checked_monotonic_ns", "result", "status"}
HEADER_PROBLEMS = {"missing_correlation_headers", "incomplete_correlation_headers", "duplicate_correlation_header",
    "unexpected_correlation_header", "invalid_correlation_header", "noncanonical_correlation_sequence",
    "unexpected_correlation_producer", "unexpected_correlation_enrollment"}


def canonical(value):return correlation.canonical(value)
def sha(raw):return correlation.sha(raw)


def _sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:os.fsync(fd)
        finally:os.close(fd)


def _create(path, raw):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    _sync_directory(path.parent)


def load_scheduler():
    sibling = Path(__file__).with_name("normal_load_client_r08b_base.py")
    path = sibling if sibling.is_file() else Path(__file__).resolve().parents[1] / "continuous-native-r08b/normal_load_client.py"
    if sha(path.read_bytes()) != FROZEN_SCHEDULER_SHA256:
        raise ValueError("unchanged normal scheduler source required")
    spec = importlib.util.spec_from_file_location("correlation_v2_frozen_scheduler", path)
    legacy = importlib.util.module_from_spec(spec); spec.loader.exec_module(legacy)
    return legacy


def source_pins():
    load_scheduler()
    return {"client": sha(Path(__file__).read_bytes()), "correlation_contract": sha(Path(correlation.__file__).read_bytes()),
            "frozen_scheduler": FROZEN_SCHEDULER_SHA256}


def validate_enrollment(value):
    fields = {"schema_version", "kind", "source_sha256", "server_producer_id", "producer_enrollment_canonical_sha256",
              "own_principal", "credentials_file", "target", "ca_sha256"}
    if (not isinstance(value, dict) or set(value) != fields or type(value["schema_version"]) is not int or value["schema_version"] != 1
            or value["kind"] != "root_pinned_normal_client_correlation_v2" or value["source_sha256"] != source_pins()
            or value["target"] != TARGET or not isinstance(value["own_principal"], str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", value["own_principal"])):
        raise ValueError("new own-account client source enrollment required")
    correlation.identifier(value["server_producer_id"])
    for name in ("producer_enrollment_canonical_sha256", "ca_sha256"):
        if not isinstance(value[name], str) or not correlation.SHA.fullmatch(value[name]):
            raise ValueError("independent source and CA pins required")
    credential = PurePosixPath(value["credentials_file"])
    if (not credential.is_absolute() or PurePosixPath("/home/lab02/.config/lab02-corporate-cohort-v3") not in credential.parents
            or ".." in credential.parts or credential.as_posix() != value["credentials_file"]):
        raise ValueError("scoped own credential path required")
    return value


def _protected(path, *, owner, maximum, private=False):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical protected input required")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != owner
            or info.st_mode & 0o022 or not 0 < info.st_size <= maximum
            or private and stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("protected input custody differs")
    for parent in path.parents:
        item = parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(item.st_mode) or item.st_uid not in {0, owner} or item.st_mode & 0o022:
            raise ValueError("protected input ancestor differs")
    return path.read_bytes()


def _own_password(enrollment):
    raw = _protected(enrollment["credentials_file"], owner=1000, maximum=8192, private=True)
    value = json.loads(raw)
    if (not isinstance(value, dict) or set(value) != {"username", "password"}
            or value["username"] != enrollment["own_principal"]
            or not isinstance(value["password"], str) or not 1 <= len(value["password"]) <= 256):
        raise ValueError("one enrolled own credential required")
    return value["password"]


def process_identity():
    if os.name != "posix" or not Path("/proc/self/stat").is_file():
        raise ValueError("independent Linux process custody is required for a live client")
    proc = Path("/proc/self")
    executable = Path(os.readlink(proc / "exe"))
    tail = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    return {"boot_id": correlation.identifier(Path("/proc/sys/kernel/random/boot_id").read_text().strip()),
            "pid": os.getpid(), "start_ticks": int(tail[19]), "executable": str(executable),
            "executable_sha256": sha(executable.read_bytes()), "argv_sha256": sha((proc / "cmdline").read_bytes()),
            "identity_source": "linux_proc"}


class Journal:
    def __init__(self, path, enrollment, *, offline_identity=None):
        validate_enrollment(enrollment)
        self.path = Path(path); self.enrollment = json.loads(canonical(enrollment)); self.lock = threading.Lock()
        self.producer_id = str(uuid.uuid4()); self.count = 0; self.counts = Counter(); self.fault = False
        identity = process_identity() if offline_identity is None else dict(offline_identity)
        if offline_identity is not None:identity["identity_source"] = "explicit_offline_fixture"
        self.metadata = {"schema_version": 2, "kind": KIND, "revision": REVISION, "producer_id": self.producer_id,
            "process": identity, "source_sha256": source_pins(), "enrollment_sha256": sha(canonical(enrollment)),
            "created_wall_ns": time.time_ns(), "created_monotonic_ns": time.monotonic_ns(),
            "durability": "fsync_each_complete_line", "private_metadata_not_model_features": True,
            "server_correlation_claims_are_not_source_authentication_or_benign_intent": True}
        metadata_raw = canonical(self.metadata) + b"\n"
        _create(self.path.with_name("producer-v2.json"), metadata_raw)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        os.fsync(self.fd); _sync_directory(self.path.parent)
        self.identity = os.fstat(self.fd); self.offset = 0; self.previous = sha(metadata_raw); self.digest = hashlib.sha256()

    def record(self, row):
        if set(row) == REQUEST_FIELDS:
            if (row["kind"] != "operator_control_not_observation_v2" or row["method"] not in {"GET", "POST"}
                    or row["route"] not in ROUTES):raise ValueError("closed private request ledger schema required")
            if row["response_claim"] is not None:
                correlation.validate_claim(row["response_claim"])
                if row["response_claim"]["producer_id"] != self.enrollment["server_producer_id"]:
                    raise ValueError("client record source differs from enrolled API")
                if row["response_claim"]["producer_enrollment_canonical_sha256"] != self.enrollment["producer_enrollment_canonical_sha256"]:
                    raise ValueError("client record canonical producer enrollment differs")
        elif set(row) == SKIP_FIELDS:
            if (row["kind"] != "operator_control_not_observation" or row["result"] not in {"skipped_busy_slot", "skipped_late_slot"}
                    or row["status"] is not None):raise ValueError("closed scheduling skip schema required")
        else:raise ValueError("arbitrary fields or payloads cannot enter the client ledger")
        if row["phase"] not in {"warmup", "measurement"} or type(row["block"]) is not int or not 1 <= row["block"] <= 9 or type(row["browser"]) is not int or not 0 <= row["browser"] < 5:
            raise ValueError("fixed private normal control coordinates required")
        with self.lock:
            if self.fault:raise ValueError("client ledger fault requires a new producer")
            try:
                current, path = os.fstat(self.fd), self.path.lstat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_nlink) != (self.identity.st_dev, self.identity.st_ino, self.offset, 1) or (path.st_dev, path.st_ino, path.st_size, path.st_nlink) != (current.st_dev, current.st_ino, self.offset, 1):
                    raise ValueError("client journal FD/path replaced or truncated")
                envelope = {"schema_version": 2, "kind": KIND, "producer_id": self.producer_id,
                            "sequence": self.count + 1, "previous_sha256": self.previous, "request": row}
                raw = canonical(envelope) + b"\n"
                if len(raw) > 16384:raise ValueError("bounded client record exceeded")
                remaining = memoryview(raw)
                while remaining:
                    written = os.write(self.fd, remaining)
                    if not written:raise OSError("short private client write")
                    remaining = remaining[written:]
                os.fsync(self.fd)
                self.count += 1; self.offset += len(raw); self.previous = sha(raw[:-1]); self.digest.update(raw)
                self.counts[(row["phase"], row.get("transport_result", row.get("result")), row["status"])] += 1
            except Exception:
                self.fault = True
                raise

    def close(self):
        if self.fd is not None:
            os.fsync(self.fd); os.close(self.fd); self.fd = None
        return {"rows": self.count, "bytes": self.offset, "sha256": self.digest.hexdigest(), "last_record_sha256": self.previous,
                "fault": self.fault, "counts": [{"phase": key[0], "result": key[1], "status": key[2], "count": count}
                    for key, count in sorted(self.counts.items(), key=lambda pair: repr(pair[0]))]}


def _safe_error(exc):
    module, name = type(exc).__module__, type(exc).__name__
    return name if module in {"builtins", "requests.exceptions", "urllib3.exceptions", "ssl", "socket"} and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) else "Exception"


def _header_claim(response, expected_producer, producer_enrollment_canonical_sha256):
    # requests.Response.headers may have collapsed duplicates; use the raw
    # parsed HTTPHeaderDict instead. Do not retain any other header values.
    raw = getattr(getattr(response, "raw", None), "headers", None)
    if raw is None or not callable(getattr(raw, "getlist", None)) or not callable(getattr(raw, "keys", None)):
        return None, "header_multiplicity_unavailable"
    try:
        names = list(raw.keys())
        if any(name.lower().startswith("x-lab02-") and name.lower() not in correlation.HEADER_FIELDS for name in names):
            return None, "unexpected_correlation_header"
        pairs = [(name, value) for name in correlation.HEADER_FIELDS for value in raw.getlist(name)]
        return correlation.parse_headers(pairs, expected_producer,
            producer_enrollment_canonical_sha256=producer_enrollment_canonical_sha256), "parsed"
    except (ValueError, TypeError) as exc:
        reason = str(exc)
        return None, reason if reason in HEADER_PROBLEMS else "invalid_correlation_headers"


def _request(session, method, route, journal, *, block, browser, phase, slot=None, due=None, body=None):
    if method not in {"GET", "POST"} or route not in ROUTES:
        raise ValueError("only the fixed normal routes are enrolled")
    if method == "POST":
        if route != "/api/login" or not isinstance(body, dict) or set(body) != {"username", "password"} or body["username"] not in {"emp_tr", journal.enrollment["own_principal"]}:
            raise ValueError("only the enrolled own-account login is allowed")
        # The frozen scheduler uses emp_tr as its historical own-account slot.
        # V2 sends the separately enrolled case account, never another target.
        body = {"username": journal.enrollment["own_principal"], "password": body["password"]}
    invoke_wall, invoke_mono = time.time_ns(), time.monotonic_ns()
    observed = {"calls": 0, "claim": None, "parse": "headers_callback_unobserved", "wall": None, "mono": None}
    def headers_callback(response, *args, **kwargs):
        observed["calls"] += 1
        if observed["calls"] != 1:
            observed.update(claim=None, parse="duplicate_response_headers_callback")
        else:
            observed.update(wall=time.time_ns(), mono=time.monotonic_ns())
            observed["claim"], observed["parse"] = _header_claim(response, journal.enrollment["server_producer_id"],
                journal.enrollment["producer_enrollment_canonical_sha256"])
        return response
    status = None; result = "transport_failure"; error = None; size = 0
    returned_wall = returned_mono = complete_wall = complete_mono = None
    response = None
    try:
        response = session.request(method, TARGET + route, json=body, timeout=(2, 3), allow_redirects=False,
                                   stream=True, hooks={"response": [headers_callback]})
        returned_wall, returned_mono = time.time_ns(), time.monotonic_ns()
        status = int(response.status_code)
        if not 100 <= status <= 599:raise ValueError("invalid HTTP status")
        for chunk in response.iter_content(8192):
            if not isinstance(chunk, bytes):raise ValueError("response bytes required")
            size += len(chunk)
            if size > correlation.MAX_BODY:raise ValueError("ordinary response size bound exceeded")
        complete_wall, complete_mono = time.time_ns(), time.monotonic_ns()
        response.close(); response = None; result = "response"
    except Exception as exc:error = _safe_error(exc)
    finally:
        if response is not None:
            try:response.close()
            except Exception:pass
    row = {"kind": "operator_control_not_observation_v2", "block": block, "browser": browser, "phase": phase,
           "slot": slot, "method": method, "route": route, "scheduled_monotonic_ns": None if due is None else round(due*1e9),
           "invoke_wall_ns": invoke_wall, "invoke_monotonic_ns": invoke_mono,
           "response_headers_callback_wall_ns": observed["wall"], "response_headers_callback_monotonic_ns": observed["mono"],
           "response_headers_return_wall_ns": returned_wall, "response_headers_return_monotonic_ns": returned_mono,
           "body_complete_wall_ns": complete_wall, "body_complete_monotonic_ns": complete_mono,
           "return_wall_ns": time.time_ns(), "return_monotonic_ns": time.monotonic_ns(), "transport_result": result,
           "status": status, "response_byte_count": size, "error_type": error, "response_claim": observed["claim"],
           "response_claim_parse": observed["parse"], "request_completion": "body_complete" if complete_mono is not None else "incomplete"}
    journal.record(row)
    return result == "response" and observed["parse"] == "parsed", status


def scheduler_namespace():
    """Private function globals keep the historical module byte-for-byte intact."""
    original = load_scheduler(); namespace = dict(vars(original))
    namespace.update(__file__=__file__, ROOT=ROOT, CA=CA, _request=_request, _create=_create)
    for name in ("_gate", "_run_browser", "run_block"):
        function = getattr(original, name)
        namespace[name] = types.FunctionType(function.__code__, namespace, function.__name__, function.__defaults__, function.__closure__)
        namespace[name].__kwdefaults__ = None if function.__kwdefaults__ is None else dict(function.__kwdefaults__)
    namespace["run_block"].__kwdefaults__["gate"] = namespace["_gate"]
    return namespace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", required=True); parser.add_argument("--enrollment", required=True, type=Path)
    parser.add_argument("--readiness-only", action="store_true")
    args = parser.parse_args(); correlation.identifier(args.run_id)
    if os.name != "posix" or os.geteuid() != 1000:raise ValueError("existing Linux USERS account required")
    enrolled_raw = _protected(args.enrollment, owner=0, maximum=16384)
    configured = validate_enrollment(json.loads(enrolled_raw))
    if sha(_protected(CA, owner=0, maximum=65536)) != configured["ca_sha256"]:raise ValueError("independently pinned client CA changed")
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    for parent in (ROOT,) + tuple(ROOT.parents):
        info = parent.lstat()
        if parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0,1000} or info.st_mode & 0o022:
            raise ValueError("private output ancestor required")
    run = ROOT / args.run_id; run.mkdir(mode=0o700); _sync_directory(ROOT)
    journal = Journal(run / "requests-v2.jsonl", configured)
    status, error, blocks = "failed", None, []
    try:
        password = _own_password(configured); scheduler = scheduler_namespace()
        for block, rate in enumerate((1,) if args.readiness_only else scheduler["RATES"], 1):
            blocks.append(scheduler["run_block"](run, journal, block, rate, password, duration_s=30 if args.readiness_only else 600))
        status = "completed"
    except Exception as exc:error = _safe_error(exc)
    report = {"schema_version": 2, "kind": KIND, "status": status, "error_type": error,
              "readiness_only": args.readiness_only, "blocks": blocks, "request_journal": journal.close(),
              "source_sha256": source_pins(), "client_enrollment_sha256": sha(enrolled_raw),
              "credential_cookie_or_body_in_output": False, "ground_truth_or_benign_session_designation": False}
    _create(run / "result-v2.json", canonical(report))
    print(json.dumps({"status": status, "run_id": args.run_id, "readiness_only": args.readiness_only}), flush=True)
    return 0 if status == "completed" else 2


if __name__ == "__main__":raise SystemExit(main())
