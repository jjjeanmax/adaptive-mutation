"""Small signed laboratory authorization registry, independent of state labels.

The producer supplies ONLY actual authenticated subjects, action and server
time. It must obtain them from LDAP/server sessions or a verified TLS peer,
never URI/body/header identity assertions. Registry custody and producer/raw
capture admission remain separate boundaries. A valid credential does not
attest that its holder is uncompromised or that an action has benign intent.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from types import MappingProxyType

MAX_REGISTRY_BYTES = 65536
PRINCIPAL_TYPES = {"employee", "tester", "service", "monitor", "customer"}
OPERATIONS = {"http_request", "auth_attempt", "open_session", "inventory", "remote_inventory", "read_fixture"}
METHODS = {"GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"}
DUAL_USE_MODE = "conservative_approved_native_dual_use_uncertain"
_TOKEN = object()
_SHA = re.compile(r"[a-f0-9]{64}\Z")


def _text(value):
    return (isinstance(value, str) and 0 < len(value) <= 128 and value.strip() == value
            and value.lower() not in {"unknown", "none", "null", "-"}
            and not any(ord(char) < 32 for char in value))


def _fields(value, expected, name):
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("invalid authorization " + name + " fields")


def _epoch(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("authorization time must be finite and nonnegative")
    return float(value)


def _sha(value):
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def canonical_payload(payload):
    """Exact Ed25519 signing bytes; never a pretty-printed JSON representation."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate authorization JSON field")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("nonfinite authorization JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def _openssl(executable):
    if executable:
        return str(executable)
    found = shutil.which("openssl")
    if found:
        return found
    # The local scientific venv need not install another crypto package.
    installed = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    if os.name == "nt" and installed.is_file():
        return str(installed)
    raise ValueError("OpenSSL is required to verify the authorization issuer")


def _verify_signature(payload, signature, public_key, executable):
    with tempfile.TemporaryDirectory(prefix="lab02-authz-verify-") as directory:
        root = Path(directory)
        (root/"payload").write_bytes(payload)
        (root/"signature").write_bytes(signature)
        (root/"issuer.pub").write_bytes(public_key)
        try:
            result = subprocess.run([_openssl(executable), "pkeyutl", "-verify", "-pubin", "-rawin",
                "-inkey", str(root/"issuer.pub"), "-in", str(root/"payload"), "-sigfile", str(root/"signature")],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError("authorization signature verifier unavailable") from exc
        if result.returncode != 0:
            raise ValueError("authorization issuer signature verification failed")


def _scope(scope):
    _fields(scope, {"asset_id", "operation", "route", "method"}, "ticket scope")
    if not _text(scope["asset_id"]) or scope["operation"] not in OPERATIONS:
        raise ValueError("unknown authorization scope asset/action")
    if scope["operation"] in {"http_request", "auth_attempt"}:
        route = scope["route"]
        if (not isinstance(route, str) or not 1 <= len(route) <= 128 or not route.startswith("/")
                or any(char in route for char in "?#*\\") or any(ord(char) < 32 for char in route)
                or scope["method"] not in METHODS):
            raise ValueError("authorization HTTP scope requires an exact route and method")
    elif scope["route"] is not None or scope["method"] is not None:
        raise ValueError("native authorization scope cannot assert HTTP fields")


class AuthorizationRegistry:
    def __init__(self, payload, digest, key_digest, signature_digest, *, _token=None):
        if _token is not _TOKEN:
            raise ValueError("authorization registry requires the signed issuer loader")
        self.registry_id, self.issuer_id, self.issued_epoch = payload["registry_id"], payload["issuer_id"], payload["issued_epoch"]
        self.registry_sha256, self.public_key_sha256, self.signature_sha256 = digest, key_digest, signature_digest
        self.subjects = MappingProxyType({(s["kind"], s["identifier"]): MappingProxyType(dict(s)) for s in payload["subjects"]})
        self.tickets = tuple(MappingProxyType({**ticket, "scopes": tuple(MappingProxyType(dict(scope)) for scope in ticket["scopes"])})
                             for ticket in payload["tickets"])


def verify_registry(raw, public_key, *, expected_issuer, expected_public_key_sha256, openssl_executable=None):
    """Verify captured/operator bytes; this function does not assert file custody.

    Envelope: {payload:{schema_version:1,registry_id,issuer_id,issued_epoch,
    subjects:[{kind:'ldap_principal'|'certificate_sha256',identifier,
    principal_id,principal_type,allowlisted}],tickets:[{ticket_id,issuer_id,
    principal_id,valid_from_epoch,valid_until_epoch,status:'approved'|'revoked',
    scopes:[{asset_id,operation,route,method}]}]},signature_base64}.
    The enrolled public key must be Ed25519 SubjectPublicKeyInfo PEM.
    """
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_REGISTRY_BYTES:
        raise ValueError("authorization registry exceeds its 64KiB bound")
    if not isinstance(public_key, bytes) or not 0 < len(public_key) <= 4096 or not _sha(expected_public_key_sha256):
        raise ValueError("authorization requires a bounded independently pinned issuer key")
    if hashlib.sha256(public_key).hexdigest() != expected_public_key_sha256 or not _text(expected_issuer):
        raise ValueError("authorization issuer public-key pin mismatch")
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----\s*", public_key)
    try:
        der = base64.b64decode(b"".join(match[1].split()), validate=True) if match else b""
    except ValueError:
        der = b""
    if len(der) != 44 or not der.startswith(bytes.fromhex("302a300506032b6570032100")):
        raise ValueError("authorization issuer key must be Ed25519 SubjectPublicKeyInfo")
    envelope = _json(raw)
    _fields(envelope, {"payload", "signature_base64"}, "signed envelope")
    try:
        signature = base64.b64decode(envelope["signature_base64"], validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid authorization signature encoding") from exc
    if len(signature) != 64:
        raise ValueError("authorization requires an Ed25519 signature")
    payload = envelope["payload"]
    _fields(payload, {"schema_version", "registry_id", "issuer_id", "issued_epoch", "subjects", "tickets"}, "registry")
    if type(payload["schema_version"]) is not int or payload["schema_version"] != 1 or not _text(payload["registry_id"]) or payload["issuer_id"] != expected_issuer:
        raise ValueError("unsupported authorization registry or issuer")
    _epoch(payload["issued_epoch"])
    _verify_signature(canonical_payload(payload), signature, public_key, openssl_executable)
    subjects, tickets = payload["subjects"], payload["tickets"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= 128 or not isinstance(tickets, list) or len(tickets) > 128:
        raise ValueError("authorization registry inventory exceeds its bound")
    seen, principals = set(), set()
    for subject in subjects:
        _fields(subject, {"kind", "identifier", "principal_id", "principal_type", "allowlisted"}, "subject")
        if (subject["kind"] not in {"ldap_principal", "certificate_sha256"} or not _text(subject["principal_id"])
                or subject["principal_type"] not in PRINCIPAL_TYPES or type(subject["allowlisted"]) is not bool):
            raise ValueError("invalid authorization subject")
        identifier = subject["identifier"]
        if (subject["kind"] == "certificate_sha256" and not _sha(identifier) or
                subject["kind"] == "ldap_principal" and (not isinstance(identifier, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", identifier))):
            raise ValueError("invalid authenticated authorization subject identifier")
        key = subject["kind"], identifier
        if key in seen:
            raise ValueError("duplicate/conflicting authorization subject")
        seen.add(key);principals.add(subject["principal_id"])
    ticket_ids = set()
    for ticket in tickets:
        _fields(ticket, {"ticket_id", "issuer_id", "principal_id", "valid_from_epoch", "valid_until_epoch", "status", "scopes"}, "ticket")
        if (not _text(ticket["ticket_id"]) or ticket["ticket_id"] in ticket_ids or ticket["issuer_id"] != expected_issuer
                or ticket["principal_id"] not in principals or ticket["status"] not in {"approved", "revoked"}
                or _epoch(ticket["valid_until_epoch"]) <= _epoch(ticket["valid_from_epoch"])):
            raise ValueError("invalid authorization ticket issuer/principal/validity")
        scopes = ticket["scopes"]
        if not isinstance(scopes, list) or not 1 <= len(scopes) <= 32:
            raise ValueError("bounded explicit authorization scopes required")
        for scope in scopes:
            _scope(scope)
        if len({canonical_payload(scope) for scope in scopes}) != len(scopes):
            raise ValueError("duplicate authorization ticket scope")
        ticket_ids.add(ticket["ticket_id"])
    return AuthorizationRegistry(payload, hashlib.sha256(raw).hexdigest(), expected_public_key_sha256,
                                 hashlib.sha256(signature).hexdigest(), _token=_TOKEN)


def _read_root_file(path, limit):
    if os.name != "posix":
        raise ValueError("root-protected authorization loader requires POSIX ownership; use verified captured bytes on the operator host")
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("authorization file must be a canonical absolute path")
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("authorization file/ancestors require root ownership and protected permissions")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("authorization input must be one root-owned regular file")
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    if not 0 < len(raw) <= limit:
        raise ValueError("authorization input size exceeds its bound")
    return raw


def load_registry(path, public_key_path, *, expected_issuer, expected_public_key_sha256, openssl_executable=None):
    """Producer entry point: root-protected files AND enrolled issuer signature."""
    return verify_registry(_read_root_file(path, MAX_REGISTRY_BYTES), _read_root_file(public_key_path, 4096),
        expected_issuer=expected_issuer, expected_public_key_sha256=expected_public_key_sha256,
        openssl_executable=openssl_executable)


class ContextAssessment:
    def __init__(self, export, *, _token=None):
        if _token is not _TOKEN:
            raise ValueError("authorization assessment requires verified source/registry computation")
        self._export = json.dumps(export, sort_keys=True, allow_nan=False)
        self._source_context = MappingProxyType(dict(export["source_context"]))
        self.observation = MappingProxyType(dict(export["observation"]))
        self.available = export["status"] == "known"
        self.issuer_id, self.public_key_sha256 = export["issuer_id"], export["public_key_sha256"]
    def to_dict(self):
        return json.loads(self._export)
    @property
    def source_context(self):
        # Existing feature/JSON consumers accept dictionaries. Never expose
        # the verified assessment's stored context for mutation.
        return dict(self._source_context)


def assess_context(registry, *, authenticated_principal=None, peer_certificate_sha256=None,
                   asset_id, operation, server_epoch, route=None, method=None):
    """Compute facts from an actual authenticator result, never request claims.

    approved_ticket_active means administratively approved/not revoked;
    window_valid separately checks server time. Every flag refers to ONE ticket
    so an expired matching scope cannot combine with a different active ticket.
    Unavailable/unknown context cannot authorize or classify activity as q0.
    """
    now = _epoch(server_epoch)
    observation = {"asset_id": asset_id, "operation": operation, "route": route, "method": method, "server_epoch": now}
    _scope({key: observation[key] for key in ("asset_id", "operation", "route", "method")})
    context = {"identity_verified": False, "allowlisted": False, "corporate_vpn": False, "managed_device": False,
               "approved_ticket_active": False, "scope_match": False, "window_valid": False, "principal_type": "unknown"}
    export = {"schema_version": 1, "kind": "protected_authorization_context", "status": "unavailable",
              "issuer_id": None, "registry_sha256": None, "public_key_sha256": None, "signature_sha256": None,
              "principal_id": None, "ticket_id": None, "source_context": context, "observation": observation, "reasons": []}
    if registry is None:
        export["reasons"].append("authorization_registry_unavailable")
    else:
        if not isinstance(registry, AuthorizationRegistry):
            raise ValueError("authorization context requires a verified issuer registry")
        export.update(issuer_id=registry.issuer_id, registry_sha256=registry.registry_sha256,
                      public_key_sha256=registry.public_key_sha256, signature_sha256=registry.signature_sha256)
        subjects = []
        for kind, value in (("ldap_principal", authenticated_principal), ("certificate_sha256", peer_certificate_sha256)):
            if value is not None:
                subject = registry.subjects.get((kind, value))
                if subject is None:
                    export["reasons"].append("unregistered_authenticated_subject")
                else:
                    subjects.append(subject)
        if now < registry.issued_epoch:
            export["reasons"].append("authorization_registry_not_yet_issued")
        if not subjects:
            export["reasons"].append("authenticated_source_identity_unavailable")
        elif len({subject["principal_id"] for subject in subjects}) != 1 or len({subject["principal_type"] for subject in subjects}) != 1:
            export["reasons"].append("conflicting_authenticated_source_identities")
        if not export["reasons"]:
            principal = subjects[0]["principal_id"]
            export.update(status="known", principal_id=principal)
            context.update(identity_verified=True, allowlisted=all(subject["allowlisted"] for subject in subjects),
                           principal_type=subjects[0]["principal_type"])
            choices = []
            for ticket in registry.tickets:
                if ticket["principal_id"] != principal or ticket["status"] != "approved":
                    continue
                valid = ticket["valid_from_epoch"] <= now < ticket["valid_until_epoch"]
                scope = any(all(entry[key] == observation[key] for key in ("asset_id", "operation", "route", "method")) for entry in ticket["scopes"])
                choices.append(((valid and scope, valid, scope), ticket, valid, scope))
            if choices:
                _, ticket, valid, scope = max(choices, key=lambda entry: entry[0])
                export["ticket_id"] = ticket["ticket_id"]
                context.update(approved_ticket_active=True, window_valid=bool(valid), scope_match=bool(scope))
                if not valid or not scope:
                    export["reasons"].append("action_outside_authorized_scope_or_time")
            else:
                export["reasons"].append("approved_authorization_ticket_unavailable")
    export["assessment_sha256"] = hashlib.sha256(canonical_payload(export)).hexdigest()
    return ContextAssessment(export, _token=_TOKEN)


def assess_native_authorization(record, candidate_state, profile, assessments_by_event=None):
    """Common symmetry guard AFTER independent raw source-context admission.

    The mapping must contain recomputed ContextAssessment instances, not event
    booleans or serialized claims. Native outcome admission still proves effects.
    This helper alone neither authenticates a mapping's raw-event association
    nor assigns a state. Root runtime must admit that association independently.
    """
    contract = profile.get("native_authorization_contract")
    if contract is None:
        return None
    _fields(contract, {"schema_version", "mode", "issuer_id", "public_key_sha256"}, "native dual-use contract")
    if type(contract["schema_version"]) is not int or contract["schema_version"] != 1 or contract["mode"] != DUAL_USE_MODE or not _text(contract["issuer_id"]) or not _sha(contract["public_key_sha256"]):
        raise ValueError("unsupported native authorization ambiguity contract")
    anchors = {3: "discovery_action", 4: "remote_session_open", 5: "collection_action"}
    operations = {"execution_context": "open_session", "discovery_action": "inventory", "remote_connection": "remote_inventory",
                  "remote_authentication": "open_session", "remote_session_open": "open_session", "collection_action": "read_fixture"}
    events = [event for event in record.get("events", []) if event.get("operation") in operations]
    # A source-side remote_connection targets INTERNAL, but the operation was
    # executed on DMZ. Its scope must bind the independently admitted actor
    # asset, rather than mistaking the network destination for that asset.
    native_assets = {fact.get("event_id"): fact.get("asset_id")
                     for fact in record.get("native_observations", []) if isinstance(fact, dict)}
    required = candidate_state in {0, 3, 4, 5} and bool(events)
    result = {"required": required, "applicable": True, "reasons": [], "mode": DUAL_USE_MODE}
    if not required:
        return result
    statuses = []
    for event in events:
        assessment = (assessments_by_event or {}).get(event.get("event_id"))
        if (not isinstance(assessment, ContextAssessment) or not assessment.available
                or assessment.issuer_id != contract["issuer_id"] or assessment.public_key_sha256 != contract["public_key_sha256"]
                or assessment.observation["operation"] != operations[event["operation"]]
                or assessment.observation["asset_id"] != native_assets.get(event.get("event_id"), event.get("target"))):
            statuses.append("unavailable")
        else:
            context = assessment.source_context
            statuses.append("approved" if all(context[key] is True for key in
                ("identity_verified", "approved_ticket_active", "scope_match", "window_valid")) else "outside")
    if "unavailable" in statuses:
        reason = "native_authorization_context_unavailable"
    elif candidate_state == 0:
        reason = ("native_authorization_context_unavailable" if "unavailable" in statuses else
                  "unexpected_native_effects_no_benign_support" if "outside" in statuses else DUAL_USE_MODE)
    elif any(status == "outside" and event["operation"] == anchors[candidate_state]
             for event, status in zip(events, statuses)):
        return result  # Still subject to the independent audited native gate.
    else:
        reason = DUAL_USE_MODE if "approved" in statuses else "native_effect_without_state_specific_abuse_support"
    return {**result, "applicable": False, "reasons": [reason]}
