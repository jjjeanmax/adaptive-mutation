"""Offline-first V3 correlation boundary over the unchanged V2 API.

Response fields are correlation claims, not signatures, source custody, intent,
or ground truth. A consumer must independently capture and authenticate the
matching protected record and its first receipt. No V2 source kind admits V3.
The separate CLI/unit are staging references; this module activates nothing.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from http.cookies import SimpleCookie
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import threading
from types import MappingProxyType
import uuid

REVISION = "committed-request-response-correlation-v3"
KIND = "committed_api_response_correlation_v3"
ENROLLMENT_KIND = "separately_enrolled_api_response_correlation_v3"
MAX_BODY = 262144
MAX_RECORD = 65536
MAX_REQUESTS = 100000
LEGACY_PINS = {
    "base": "f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca",
    "wrapper": "844737a1d38255915dfc436a8ae8a4bb48d5f4cfeddfd120e0c55f7a46e7d14e",
    "contract": "f488585fff83aafe53d2a38476d6dbd44a8a201b8a8f001b5324a1e1bd4428f8",
    "authz": "d75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a",
}
HEADER_FIELDS = {
    "x-lab02-proof-version": "version",
    "x-lab02-producer-id": "producer_id",
    "x-lab02-sensor-id": "sensor_id",
    "x-lab02-request-id": "request_id",
    "x-lab02-server-session-id": "server_session_id",
    "x-lab02-authentication-ref": "authentication_ref",
    "x-lab02-journal-sequence": "journal_sequence",
    "x-lab02-record-sha256": "record_sha256",
    "x-lab02-producer-enrollment-canonical-sha256": "producer_enrollment_canonical_sha256",
}
SHA = re.compile(r"[0-9a-f]{64}\Z")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:os.fsync(fd)
        finally:os.close(fd)


def identifier(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("canonical public UUID required")
    return value


def load_legacy():
    """Load only the enrolled immutable API chain; reject module alias collisions."""
    staged = Path(__file__).with_name("legacy-v2")
    folder = staged if staged.is_dir() else Path(__file__).resolve().parents[1] / "corporate-services-v2"
    authz_path = folder / "authz_context.py"
    if not authz_path.is_file():authz_path = Path(__file__).resolve().parents[2] / "authz_context.py"
    if sha(authz_path.read_bytes()) != LEGACY_PINS["authz"]:
        raise ValueError("frozen authorization source changed")
    authz = sys.modules.get("authz_context")
    if authz is not None and sha(Path(authz.__file__).read_bytes()) != LEGACY_PINS["authz"]:
        raise ValueError("different authorization source already loaded")
    if authz is None:
        spec = importlib.util.spec_from_file_location("authz_context", authz_path)
        authz = importlib.util.module_from_spec(spec);sys.modules["authz_context"] = authz;spec.loader.exec_module(authz)
    path = folder / "api_contract.py"
    if sha(path.read_bytes()) != LEGACY_PINS["contract"]:
        raise ValueError("frozen V2 contract changed")
    existing = sys.modules.get("api_contract")
    if existing is not None and sha(Path(existing.__file__).read_bytes()) != LEGACY_PINS["contract"]:
        raise ValueError("different API contract already loaded")
    if existing is None:
        spec = importlib.util.spec_from_file_location("api_contract", path)
        existing = importlib.util.module_from_spec(spec)
        sys.modules["api_contract"] = existing
        spec.loader.exec_module(existing)
    path = folder / "corporate_api_v2.py"
    if sha(path.read_bytes()) != LEGACY_PINS["wrapper"]:
        raise ValueError("frozen V2 wrapper changed")
    spec = importlib.util.spec_from_file_location("correlation_v3_frozen_api_v2", path)
    legacy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(legacy)
    if legacy.source_hashes() != LEGACY_PINS:
        raise ValueError("frozen API source chain changed")
    return legacy


def source_pins():
    legacy = load_legacy()
    return {"frozen_api_v2": dict(legacy.source_hashes()),
            "correlation_v3": sha(Path(__file__).read_bytes()),
            "entrypoint_v3": sha(Path(__file__).with_name("corporate_api_v3.py").read_bytes())}


def legacy_source_paths():
    legacy = load_legacy()
    return {"base": Path(legacy.load_base().__file__), "wrapper": Path(legacy.__file__),
            "contract": Path(legacy.contract.__file__), "authz": Path(legacy.authz.__file__)}


def enrollment(legacy_metadata):
    """Construct an enrollment candidate; root capture must independently pin it."""
    legacy = load_legacy()
    legacy.contract.validate_metadata(legacy_metadata, LEGACY_PINS)
    return {"schema_version": 3, "kind": ENROLLMENT_KIND, "revision": REVISION,
            "legacy_metadata_v2": json.loads(canonical(legacy_metadata)), "source_sha256": source_pins(),
            "durability": "fsync_each_complete_protected_record_before_response_proof"}


def validate_enrollment(value):
    expected = {"schema_version", "kind", "revision", "legacy_metadata_v2", "source_sha256", "durability"}
    if (not isinstance(value, dict) or set(value) != expected or type(value["schema_version"]) is not int or value["schema_version"] != 3
            or value["kind"] != ENROLLMENT_KIND or value["revision"] != REVISION
            or value["source_sha256"] != source_pins()
            or value["durability"] != "fsync_each_complete_protected_record_before_response_proof"):
        raise ValueError("new V3 source enrollment required")
    load_legacy().contract.validate_metadata(value["legacy_metadata_v2"], LEGACY_PINS)
    return value


def claim_for_record(row, *, producer_enrollment_canonical_sha256):
    """Project an actual row and canonical metadata digest; no custody claim.

    The canonical digest excludes the producer file's terminating LF. It is
    distinct from producer_enrollment_raw_sha256, which pins every file byte.
    """
    if (not isinstance(producer_enrollment_canonical_sha256, str)
            or not SHA.fullmatch(producer_enrollment_canonical_sha256)):
        raise ValueError("explicit canonical producer enrollment digest required")
    producer = identifier(row["producer_id"])
    access, session = row["access"], row["session_after"]
    if session is None:
        return None
    request = identifier(access["request_id"])
    sid = identifier(session["session_id"])
    if access["sensor_id"] != "internal-api-v2:" + producer:
        raise ValueError("actual sensor and producer differ")
    if type(row["sequence"]) is not int or not 0 < row["sequence"] <= MAX_REQUESTS:
        raise ValueError("invalid committed source sequence")
    authentication = session["authentication_ref"]
    if authentication is not None:
        prefix = "api-v2:" + producer + ":"
        if not isinstance(authentication, str) or not authentication.startswith(prefix):
            raise ValueError("actual authentication reference differs")
        identifier(authentication[len(prefix):])
    elif session["principal"] is not None:
        raise ValueError("authenticated session lacks its actual reference")
    return {"version": "3", "producer_id": producer, "sensor_id": access["sensor_id"],
            "request_id": request, "server_session_id": sid, "authentication_ref": authentication,
            "journal_sequence": row["sequence"], "record_sha256": sha(canonical(row)),
            "producer_enrollment_canonical_sha256": producer_enrollment_canonical_sha256}


def validate_claim(value):
    if not isinstance(value, dict) or set(value) != set(HEADER_FIELDS.values()):
        raise ValueError("exact public correlation fields required")
    producer = identifier(value["producer_id"])
    identifier(value["request_id"]); identifier(value["server_session_id"])
    if value["version"] != "3" or value["sensor_id"] != "internal-api-v2:" + producer:
        raise ValueError("public source revision differs")
    if type(value["journal_sequence"]) is not int or not 0 < value["journal_sequence"] <= MAX_REQUESTS:
        raise ValueError("public sequence invalid")
    for name in ("record_sha256", "producer_enrollment_canonical_sha256"):
        if not isinstance(value[name], str) or not SHA.fullmatch(value[name]):
            raise ValueError("public record or canonical enrollment digest invalid")
    auth = value["authentication_ref"]
    if auth is not None:
        prefix = "api-v2:" + producer + ":"
        if not isinstance(auth, str) or not auth.startswith(prefix):
            raise ValueError("public authentication reference invalid")
        identifier(auth[len(prefix):])
    return value


def parse_headers(pairs, expected_producer=None, *, producer_enrollment_canonical_sha256=None):
    """Parse uncollapsed header pairs; invalid values are never returned/logged."""
    collected = {}
    for key, value in pairs:
        if not isinstance(key, str):raise ValueError("invalid_correlation_header")
        name = key.lower()
        if not name.startswith("x-lab02-"):
            continue
        if name not in HEADER_FIELDS:
            raise ValueError("unexpected_correlation_header")
        if name in collected:
            raise ValueError("duplicate_correlation_header")
        if not isinstance(value, str) or len(value) > 256 or "\r" in value or "\n" in value:
            raise ValueError("invalid_correlation_header")
        collected[name] = value
    if not collected:
        raise ValueError("missing_correlation_headers")
    if set(collected) != set(HEADER_FIELDS):
        raise ValueError("incomplete_correlation_headers")
    claim = {field: collected[name] for name, field in HEADER_FIELDS.items()}
    try:
        sequence = int(claim["journal_sequence"])
    except (ValueError, TypeError):
        raise ValueError("invalid_correlation_header") from None
    if str(sequence) != claim["journal_sequence"]:
        raise ValueError("noncanonical_correlation_sequence")
    claim["journal_sequence"] = sequence
    if claim["authentication_ref"] == "-":
        claim["authentication_ref"] = None
    validate_claim(claim)
    if expected_producer is not None and claim["producer_id"] != identifier(expected_producer):
        raise ValueError("unexpected_correlation_producer")
    if (producer_enrollment_canonical_sha256 is not None
            and claim["producer_enrollment_canonical_sha256"] != producer_enrollment_canonical_sha256):
        raise ValueError("unexpected_correlation_enrollment")
    return claim


@dataclass(frozen=True)
class CommitReceipt:
    claim: object
    envelope_sha256: str
    end_offset: int
    _issuer: object


@dataclass(frozen=True)
class APIRecordProjection:
    """Immutable structural/registry replay result, NOT root custody proof.

    API JSONL and native Journal/audit are different source families. This
    projection must never be handed to a native kernel-proof verifier. Its
    consumer separately proves root capture, exact first receipts and clocks;
    receiving a line alone does not establish a successful fsync response.
    envelope_bytes preserves the exact canonical row WITHOUT its LF, while
    claim_bytes is canonical JSON (b"null" for a sessionless source record).
    """
    sequence: int
    record_bytes: bytes
    envelope_bytes: bytes
    envelope_sha256: str
    claim_bytes: bytes

    def record(self):return json.loads(self.record_bytes)
    def claim(self):return json.loads(self.claim_bytes)


def verify_api_journal_v3(metadata_raw, journal_raw, registry, *, producer_enrollment_raw_sha256):
    """Verify the NEW envelope/chain, then replay unchanged V2 row semantics.

    producer_enrollment_raw_sha256 pins EXACT producer bytes including LF;
    the projected header's producer_enrollment_canonical_sha256 is recomputed
    separately from parsed canonical metadata WITHOUT LF. A root-captured raw
    enrollment pin is a prerequisite, not inferred here. Every raw line,
    sequence, UUID, occurrence timestamp and nested V2
    value is retained. An incomplete tail is refused, never silently cut off.
    Complete-prefix extraction, unavailable tails and original receipt times
    belong to the separate acquisition/admission layer.
    """
    if (not isinstance(metadata_raw, bytes) or not isinstance(journal_raw, bytes)
            or not 0 < len(metadata_raw) <= 32768 or len(journal_raw) > 512*1024*1024
            or not isinstance(producer_enrollment_raw_sha256, str) or not SHA.fullmatch(producer_enrollment_raw_sha256)
            or sha(metadata_raw) != producer_enrollment_raw_sha256):
        raise ValueError("independently pinned bounded V3 API bytes required")
    legacy = load_legacy()
    metadata = legacy.contract.strict_json(metadata_raw)
    validate_enrollment(metadata)
    if metadata_raw != canonical(metadata) + b"\n":
        raise ValueError("original canonical V3 producer bytes required")
    if journal_raw and not journal_raw.endswith(b"\n"):
        raise ValueError("incomplete V3 API tail remains unavailable")
    raw_lines = journal_raw.splitlines()
    if len(raw_lines) > MAX_REQUESTS:raise ValueError("bounded complete V3 API prefix required")
    previous = sha(metadata_raw); records = []; result = []
    expected_fields = {"schema_version", "kind", "producer_id", "sequence", "previous_sha256", "record_sha256", "api_record_v2"}
    producer = metadata["legacy_metadata_v2"]["producer_id"]
    for sequence, raw in enumerate(raw_lines, 1):
        if not 0 < len(raw)+1 <= MAX_RECORD:raise ValueError("bounded complete V3 API line required")
        envelope = legacy.contract.strict_json(raw)
        if (not isinstance(envelope, dict) or set(envelope) != expected_fields
                or type(envelope["schema_version"]) is not int or envelope["schema_version"] != 3
                or envelope["kind"] != KIND or envelope["producer_id"] != producer
                or type(envelope["sequence"]) is not int or envelope["sequence"] != sequence
                or envelope["previous_sha256"] != previous or raw != canonical(envelope)):
            raise ValueError("original V3 API chain, kind, sequence or producer differs")
        record = envelope["api_record_v2"]; record_raw = canonical(record)
        if not isinstance(record, dict) or envelope["record_sha256"] != sha(record_raw) or record.get("sequence") != sequence:
            raise ValueError("nested actual V2 record differs")
        claim = claim_for_record(record, producer_enrollment_canonical_sha256=sha(canonical(metadata)))
        records.append(record)
        result.append(APIRecordProjection(sequence, record_raw, raw, sha(raw), canonical(claim)))
        previous = sha(raw)
    # This is the original API family verifier, including actual LDAP/session
    # rotation, signed registry recomputation and rejected attempted identities.
    # No native Journal/audit protocol or state labels are substituted.
    legacy.contract.admit_rows(records, metadata["legacy_metadata_v2"], registry, expected_sources=LEGACY_PINS)
    return tuple(result)


class DurableJournal:
    """Single FD, exclusive files, complete-line hash chain, fsync per append.

    Owner/custody and actual FD identity still require an independent root
    collector. A self-produced enrollment/digest is not source authentication.
    """
    def __init__(self, directory, metadata):
        validate_enrollment(metadata)
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700)
        self.metadata = json.loads(canonical(metadata))
        self._issuer = object(); self._fault = False; self._sequence = 0
        self._seen = set(); self._lock = threading.Lock()
        raw = canonical(self.metadata) + b"\n"
        self.producer_enrollment_canonical_sha256 = sha(canonical(self.metadata))
        self.producer_enrollment_raw_sha256 = sha(raw)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(self.directory / "producer-v3.json", flags, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        self._previous = sha(raw)
        self._fd = os.open(self.directory / "requests-v3.jsonl", flags | os.O_APPEND, 0o600)
        os.fsync(self._fd)
        _sync_directory(self.directory); _sync_directory(self.directory.parent)
        self._identity = os.fstat(self._fd)
        self._offset = 0

    def append(self, name, row):
        with self._lock:
            if self._fault or name != "requests.jsonl":
                raise ValueError("V3 journal unavailable or wrong stream")
            try:
                expected = self.metadata["legacy_metadata_v2"]
                if (row["producer_id"] != expected["producer_id"] or row["case_id"] != expected["case_id"]
                        or row["sequence"] != self._sequence + 1 or row["sequence"] > MAX_REQUESTS):
                    raise ValueError("source row association or sequence differs")
                request = identifier(row["access"]["request_id"])
                if request in self._seen:
                    raise ValueError("duplicate actual request")
                claim = claim_for_record(row, producer_enrollment_canonical_sha256=self.producer_enrollment_canonical_sha256)
                event = {"schema_version": 3, "kind": KIND, "producer_id": expected["producer_id"],
                         "sequence": row["sequence"], "previous_sha256": self._previous,
                         "record_sha256": sha(canonical(row)), "api_record_v2": row}
                raw = canonical(event) + b"\n"
                if len(raw) > MAX_RECORD:
                    raise ValueError("bounded protected V3 row exceeded")
                current = os.fstat(self._fd)
                path = (self.directory / "requests-v3.jsonl").lstat()
                if (current.st_dev, current.st_ino, current.st_size, current.st_nlink) != (
                        self._identity.st_dev, self._identity.st_ino, self._offset, 1) or (
                        path.st_dev, path.st_ino, path.st_size, path.st_nlink) != (
                        current.st_dev, current.st_ino, self._offset, 1):
                    raise ValueError("protected V3 journal replaced or truncated")
                remaining = memoryview(raw)
                while remaining:
                    count = os.write(self._fd, remaining)
                    if not count:raise OSError("short protected write")
                    remaining = remaining[count:]
                os.fsync(self._fd)
                self._offset += len(raw); self._sequence += 1; self._seen.add(request)
                self._previous = sha(raw[:-1])
                return CommitReceipt(None if claim is None else MappingProxyType(claim), self._previous,
                                     self._offset, self._issuer)
            except Exception:
                self._fault = True
                raise

    def verify_commit(self, receipt, row):
        if (type(receipt) is not CommitReceipt or receipt._issuer is not self._issuer
                or receipt.end_offset != self._offset or receipt.envelope_sha256 != self._previous
                or receipt.claim != claim_for_record(row, producer_enrollment_canonical_sha256=self.producer_enrollment_canonical_sha256)):
            raise ValueError("actual durable commit required before response proof")

    def close(self):
        if self._fd is not None:
            os.close(self._fd); self._fd = None


def _response_headers(receipt, row, journal, status, original):
    headers = [(key, value) for key, value in original if not key.lower().startswith("x-lab02-")]
    journal.verify_commit(receipt, row)
    if int(status.split(" ", 1)[0]) != row["access"]["status"]:
        raise ValueError("response status differs from committed record")
    if receipt.claim is None:
        return headers
    values = dict(receipt.claim)
    cookies = []
    for key, value in headers:
        if key.lower() == "set-cookie":
            parsed = SimpleCookie(); parsed.load(value)
            cookies.extend(item.value for item in parsed.values())
    if any(cookie and any(cookie in str(value) for value in values.values()) for cookie in cookies):
        raise ValueError("public correlation must never expose a bearer cookie")
    for name, field in HEADER_FIELDS.items():
        value = values[field]
        headers.append((name, "-" if value is None else str(value)))
    return headers


def _buffered_response(app, environ, start_response, state, journal):
    """Do not send proof headers on body-generation failure or absent commit."""
    captured = {}; iterable = None
    def capture(status, headers, exc_info=None):
        if captured or exc_info is not None:
            raise ValueError("single unambiguous response required")
        captured.update(status=status, headers=list(headers))
        def unsupported_write(_):raise ValueError("streaming write response is not enrolled")
        return unsupported_write
    try:
        iterable = app(environ, capture)
        body = bytearray()
        for chunk in iterable:
            if not isinstance(chunk, bytes):raise ValueError("WSGI bytes required")
            body.extend(chunk)
            if len(body) > MAX_BODY:raise ValueError("bounded response exceeded")
        if hasattr(iterable, "close"):iterable.close();iterable = None
        if not captured:raise ValueError("response headers unavailable")
        if state.get("row") is None:
            # Unsupported methods in the pinned V2 source return ordinary400
            # before any journal callback. They have no correlation claim.
            if int(captured["status"].split(" ", 1)[0]) != 400:
                raise ValueError("response lacks committed protected record")
            headers = [(k, v) for k, v in captured["headers"] if not k.lower().startswith("x-lab02-")]
        else:
            row = state["row"]
            if (row["access"]["request_method"] != environ.get("REQUEST_METHOD", "GET")
                    or row["access"]["uri"] != load_legacy().contract.canonical_route(environ.get("PATH_INFO", ""))
                    or row["access"]["body_bytes_sent"] != len(body)):
                raise ValueError("response differs from actual committed request")
            headers = _response_headers(state["commit"], row, journal, captured["status"], captured["headers"])
        status, payload = captured["status"], bytes(body)
    except Exception:
        if iterable is not None and hasattr(iterable, "close"):
            try:iterable.close()
            except Exception:pass
        status, payload = "503 Service Unavailable", b'{"error":"correlation_source_unavailable"}'
        headers = [("Content-Type", "application/json"), ("Content-Length", str(len(payload))), ("Cache-Control", "no-store")]
    start_response(status, headers)
    return [payload]


def make_app(store, journal, registry, metadata, *, authenticate=None, clock=None):
    """Use the pinned V2 producer, with a separately enrolled V3 durable sink."""
    validate_enrollment(metadata)
    if type(journal) is not DurableJournal or journal.metadata != metadata:
        raise ValueError("matching separately enrolled durable V3 journal required")
    legacy = load_legacy(); active = {}; gate = threading.Lock()
    class Sink:
        def append(self, name, row):
            if active.get("row") is not None:raise ValueError("one protected access row per response required")
            committed = journal.append(name, row)
            active.update(row=json.loads(canonical(row)), commit=committed)
    options = {"authenticate": authenticate} if authenticate is not None else {}
    if clock is not None:options["clock"] = clock
    upstream = legacy.make_app(store, Sink(), registry, metadata["legacy_metadata_v2"], **options)
    def app(environ, start_response):
        if not gate.acquire(blocking=False):
            payload = b'{"error":"single_threaded_producer_required"}'
            start_response("503 Service Unavailable", [("Content-Type", "application/json"), ("Content-Length", str(len(payload)))])
            return [payload]
        try:
            active.clear()
            return _buffered_response(upstream, environ, start_response, active, journal)
        finally:gate.release()
    return app
