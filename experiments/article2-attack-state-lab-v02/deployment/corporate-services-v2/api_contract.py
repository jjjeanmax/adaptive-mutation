"""V2 protected HTTP source admission. No state/actor labels enter this module."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import sys
import uuid

LAB = Path(__file__).resolve().parents[2]
if (LAB / "authz_context.py").is_file() and str(LAB) not in sys.path:
    sys.path.insert(0, str(LAB))
import authz_context as authz

REVISION = "corporate-api-authorization-v2"
KIND = "measured_api_authorization_snapshot_first_receipts_v2"
BASE_SHA256 = "f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca"
NAMESPACE = "lab.test/api-v2"
ASSET = "DMZ.API"
PROXY = "10.10.10.10"
METHODS = {"GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"}
ROUTE = re.compile(r"/(?:healthz|api/(?:session|login|items(?:/[1-9][0-9]{0,8})?|unmatched/[0-9a-f]{24})|unmatched/[0-9a-f]{24})\Z")
ACCOUNT = re.compile(r"[a-z][a-z0-9_]{0,31}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    def bad(_):
        raise ValueError("non-finite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names):
        raise ValueError("unexpected V2 contract fields")


def finite(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("invalid source clock")
    return float(value)


def identifier(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("expected server UUID")
    return value


def canonical_route(path):
    """Exactly the immutable base application's normalization; no raw queries."""
    if path in {"/healthz", "/api/session", "/api/login", "/api/items"} or re.fullmatch(r"/api/items/[1-9][0-9]{0,8}", path):
        return path
    return ("/api/unmatched/" if path.startswith("/api/") else "/unmatched/") + digest(path.encode())[:24]


def sensor(producer):
    return "internal-api-v2:" + identifier(producer)


def evidence_ref(producer, request):
    return "api-v2:" + identifier(producer) + ":" + identifier(request)


def validate_metadata(meta, expected_sources):
    fields(meta, {"schema_version", "revision", "case_id", "producer_id", "pid", "boot_id", "created_epoch",
                  "source_sha256", "registry_sha256", "public_key_sha256", "issuer_id"})
    if type(meta["schema_version"]) is not int or meta["schema_version"] != 2 or meta["revision"] != REVISION:
        raise ValueError("unapproved V2 producer revision")
    for key in ("case_id", "producer_id", "boot_id"):
        identifier(meta[key])
    if type(meta["pid"]) is not int or meta["pid"] < 1 or not isinstance(meta["issuer_id"], str):
        raise ValueError("invalid producer identity")
    finite(meta["created_epoch"])
    if meta["source_sha256"] != expected_sources or set(expected_sources) != {"base", "wrapper", "contract", "authz"}:
        raise ValueError("producer source revision not separately enrolled")
    if expected_sources["base"] != BASE_SHA256 or any(not isinstance(v, str) or not SHA.fullmatch(v) for v in expected_sources.values()):
        raise ValueError("invalid source pins")
    for key in ("registry_sha256", "public_key_sha256"):
        if not isinstance(meta[key], str) or not SHA.fullmatch(meta[key]):
            raise ValueError("invalid authority pin")


def _session(value):
    if value is None:
        return
    fields(value, {"session_id", "principal", "authentication_ref"})
    identifier(value["session_id"])
    principal, proof = value["principal"], value["authentication_ref"]
    if principal is None:
        if proof is not None:
            raise ValueError("anonymous session cannot carry authentication proof")
    elif not isinstance(principal, str) or not ACCOUNT.fullmatch(principal) or not isinstance(proof, str):
        raise ValueError("invalid authenticated source session")


def contexts(registry, row):
    principal = (row["session_after"] or {}).get("principal")
    common = dict(authenticated_principal=principal, asset_id=ASSET, server_epoch=row["access"]["time"])
    result = {"http": authz.assess_context(registry, **common, operation="http_request",
                                          route=row["access"]["uri"], method=row["access"]["request_method"])}
    if row["authentication"] is not None:
        result["auth"] = authz.assess_context(registry, **common, operation="auth_attempt", route="/api/login", method="POST")
    return result


def admit_rows(rows, metadata, registry, *, expected_sources):
    """Replay actual server session/LDAP transitions, then recompute authority facts.

    Custody/source authentication is a prerequisite, supplied by capture. A
    digest or a serialized assessment alone never establishes producer truth.
    """
    validate_metadata(metadata, expected_sources)
    if (metadata["registry_sha256"] != registry.registry_sha256 or metadata["public_key_sha256"] != registry.public_key_sha256
            or metadata["issuer_id"] != registry.issuer_id):
        raise ValueError("mixed registry versions in producer case")
    if not isinstance(rows, list) or len(rows) > 100000:
        raise ValueError("bounded complete source prefix required")
    sessions, retired, requests, output = {}, set(), set(), []
    previous = metadata["created_epoch"]
    source = sensor(metadata["producer_id"])
    for sequence, row in enumerate(rows, 1):
        fields(row, {"schema_version", "revision", "case_id", "producer_id", "sequence", "access", "accepted_session_id",
                     "session_before", "session_after", "authentication", "authorization"})
        if (type(row["schema_version"]) is not int or row["schema_version"] != 2 or row["revision"] != REVISION
                or row["case_id"] != metadata["case_id"] or row["producer_id"] != metadata["producer_id"]
                or type(row["sequence"]) is not int or row["sequence"] != sequence):
            raise ValueError("mixed, truncated or reordered V2 source prefix")
        access = row["access"]
        required = {"time", "remote_addr", "sensor_id", "host", "request_id", "uri", "request_method", "status", "body_bytes_sent", "request_time"}
        if not isinstance(access, dict) or not required <= set(access) <= required | {"http_x_forwarded_for"}:
            raise ValueError("unexpected protected access fields")
        request = identifier(access["request_id"])
        if request in requests or access["sensor_id"] != source or access["host"] != "api-backend.lab.test":
            raise ValueError("replayed request or wrong sensor")
        requests.add(request)
        occurred = finite(access["time"])
        if occurred < previous:
            raise ValueError("source clock moved backwards")
        previous = occurred
        if (not isinstance(access["uri"], str) or not ROUTE.fullmatch(access["uri"])
                or access["request_method"] not in METHODS or type(access["status"]) is not int or not 100 <= access["status"] <= 599
                or type(access["body_bytes_sent"]) is not int):
            raise ValueError("invalid protected HTTP observation")
        finite(access["body_bytes_sent"]);finite(access["request_time"])
        ipaddress.IPv4Address(access["remote_addr"])
        if "http_x_forwarded_for" in access:
            ipaddress.IPv4Address(access["http_x_forwarded_for"])
            if access["remote_addr"] != PROXY:
                raise ValueError("untrusted proxy assertion")
        before, after = row["session_before"], row["session_after"]
        _session(before);_session(after)
        accepted = row["accepted_session_id"]
        if before is None:
            if accepted is not None or after is not None or row["authentication"] is not None:
                raise ValueError("source session missing")
        else:
            sid = before["session_id"]
            if sid in retired:
                raise ValueError("retired server session was reused")
            if accepted is None:
                if sid in sessions or before["principal"] is not None:
                    raise ValueError("new session must be freshly server-minted anonymous")
                sessions[sid] = before
            elif accepted != sid or sessions.get(sid) != before:
                raise ValueError("missing prior authenticated session provenance")
            auth = row["authentication"]
            if auth is not None:
                fields(auth, {"attempted_account", "result", "method", "evidence_ref"})
            if auth is None or auth["result"] == "failure":
                if after != before:
                    raise ValueError("failed/no authentication cannot replace source identity")
            if auth is not None:
                if (not isinstance(auth["attempted_account"], str) or not ACCOUNT.fullmatch(auth["attempted_account"])
                        or auth["method"] != "ldap_bind" or auth["result"] not in {"success", "failure"}
                        or auth["evidence_ref"] != evidence_ref(metadata["producer_id"], request)
                        or access["uri"] != "/api/login" or access["request_method"] != "POST"):
                    raise ValueError("invalid actual LDAP outcome")
                if auth["result"] == "success":
                    if (access["status"] != 200 or after is None or after["session_id"] in sessions or after["session_id"] in retired
                            or after["principal"] != auth["attempted_account"] or after["authentication_ref"] != auth["evidence_ref"]):
                        raise ValueError("LDAP success requires actual rotated server session")
                    retired.add(sid);sessions.pop(sid)
                    sessions[after["session_id"]] = after
                elif access["status"] != 401:
                    raise ValueError("failed LDAP outcome/status conflict")
        assessments = contexts(registry, row)
        if row["authorization"] != {key: value.to_dict() for key, value in assessments.items()}:
            raise ValueError("untrusted or inconsistent serialized authorization flags")
        output.append((row, assessments))
    return output
