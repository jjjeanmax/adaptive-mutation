"""Separately enrolled V3 emitter for the real delegated-session service.

Envelope assessments are claims until an independent collector proves the
actual Journal sender, worker/audit lineage, fixed source and signed context.
Nothing here installs a unit, signs policy, opens a listener or runs on import.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path, PurePosixPath
import re
import socket
import sys
import uuid

import contract_v3 as c

HERE = Path(__file__).resolve().parent
CONTEXT_KIND = "native_delegated_context_v3"
CONFIG = c.CONTEXT_ROOT / "enrollment.json"
REGISTRY = c.CONTEXT_ROOT / "signed-registry.json"
PUBLIC_KEY = c.CONTEXT_ROOT / "issuer.pub"
AUTHZ_SHA = "d75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a"
MAX_RECORD = 16384
OPERATIONS = {"authentication", "execution_context", "session_open", "discovery_action", "remote_connection", "fixture_read", "response_queued"}
ACTION_MAP = {"authentication":"open_session", "execution_context":"open_session", "session_open":"open_session",
              "discovery_action":"inventory", "remote_connection":"remote_inventory", "fixture_read":"read_fixture", "response_queued":"read_fixture"}


def _uuid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value or not uuid.UUID(value).int:
        raise ValueError("canonical nonzero V3 source UUID required")
    return value


def authz_module():
    existing = sys.modules.get("authz_context")
    if existing is not None:
        if c.sha(Path(existing.__file__).read_bytes()) != AUTHZ_SHA:raise ValueError("authorization source shadowed")
        return existing
    paths = (HERE / "authz_context.py", HERE.parents[1] / "authz_context.py", Path("/opt/lab02/authz_context.py"))
    path = next((item for item in paths if item.is_file()), None)
    if path is None or c.sha(path.read_bytes()) != AUTHZ_SHA:raise ValueError("frozen authorization dependency required")
    spec = importlib.util.spec_from_file_location("authz_context", path)
    module = importlib.util.module_from_spec(spec);sys.modules[spec.name] = module;spec.loader.exec_module(module)
    return module


def source_pins():
    return {**{name:c.sha((HERE/name).read_bytes()) for name in ("contract_v3.py", "native_service_v3.py", "producer_v3.py")},
            "authz_context.py":AUTHZ_SHA}


def unit_sha256():return c.sha((HERE/c.UNIT).read_bytes())


def validate_enrollment(value):
    fields = {"schema_version", "kind", "asset_id", "producer_id", "source_boot_id", "issuer_id", "public_key_sha256",
              "registry_path", "public_key_path", "outgoing_credentials", "source_sha256", "unit_sha256", "transport_sha256"}
    if (not isinstance(value, dict) or set(value) != fields or type(value["schema_version"]) is not int
            or value["schema_version"] != 3 or value["kind"] != CONTEXT_KIND or value["asset_id"] not in c.ASSETS
            or value["registry_path"] != str(REGISTRY) or value["public_key_path"] != str(PUBLIC_KEY)
            or value["source_sha256"] != source_pins() or value["unit_sha256"] != unit_sha256()
            or not isinstance(value["issuer_id"], str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value["issuer_id"])):
        raise ValueError("separate reviewed native V3 enrollment required")
    _uuid(value["producer_id"]);_uuid(value["source_boot_id"])
    for name in ("public_key_sha256", "transport_sha256"):
        if not isinstance(value[name], str) or not c.HEX64.fullmatch(value[name]):raise ValueError("explicit protected public digest required")
    entries = value["outgoing_credentials"]
    if not isinstance(entries, list) or len(entries) > 3 or (value["asset_id"] == "INTERNAL" and entries):
        raise ValueError("own-role delegated credentials belong only to DMZ")
    peers = set()
    for item in entries:
        if (not isinstance(item, dict) or set(item) != {"peer_certificate_sha256", "certificate_sha256", "certificate_path", "private_key_path"}
                or any(not isinstance(item[k], str) or not c.HEX64.fullmatch(item[k]) for k in ("peer_certificate_sha256", "certificate_sha256"))
                or item["peer_certificate_sha256"] in peers):raise ValueError("unique actual incoming-peer outgoing mapping required")
        peers.add(item["peer_certificate_sha256"])
        for name, suffix in (("certificate_path", ".crt"), ("private_key_path", ".key")):
            path = PurePosixPath(item[name])
            if path.parent != c.CONTEXT_ROOT / "tls" or not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}"+re.escape(suffix), path.name):
                raise ValueError("fixed V3 own-role credential directory required")
    return value


def registry_reference(registry):
    return {key:getattr(registry,key) for key in ("issuer_id", "registry_id", "registry_sha256", "public_key_sha256", "signature_sha256")}


def auth_key(native, fingerprint):
    return "actual-mtls-v3-"+c.sha(c.canonical({key:native[key] for key in
        ("boot_id", "pid", "start_ticks", "process_ref", "session_id")} | {"peer_certificate_sha256":fingerprint}))


class ContextEmitter:
    def __init__(self, enrollment, registry, *, sender=None):
        self.enrollment = c.strict_json(c.canonical(validate_enrollment(enrollment)))
        authz = authz_module()
        if (not isinstance(registry, authz.AuthorizationRegistry) or registry.issuer_id != enrollment["issuer_id"]
                or registry.public_key_sha256 != enrollment["public_key_sha256"]):raise ValueError("verified pinned V3 registry required")
        self.registry = registry;self.authenticated = {};self.selected_outgoing = {};self.sequence = 0
        self.sender = send if sender is None else sender

    @classmethod
    def protected(cls):
        value = validate_enrollment(c.strict_json(c.trusted_file(CONFIG)))
        transport_raw = c.trusted_file(c.CONFIG)
        transport = c.validate_config(c.strict_json(transport_raw))
        if (c.sha(transport_raw) != value["transport_sha256"] or transport["asset_id"] != value["asset_id"]
                or os.getuid() != transport["uid"] or c.process_identity()["boot_id"] != value["source_boot_id"]):
            raise ValueError("actual V3 transport, source boot or UID differs")
        for name, digest in value["source_sha256"].items():
            path = c.CODE / name if name != "authz_context.py" else PurePosixPath("/opt/lab02/authz_context.py")
            if c.sha(c.trusted_file(path)) != digest:raise ValueError("protected source implementation changed")
        if c.sha(c.trusted_file(PurePosixPath("/etc/systemd/system")/c.UNIT)) != value["unit_sha256"]:
            raise ValueError("protected native V3 unit changed")
        authz = authz_module()
        registry = authz.load_registry(value["registry_path"], value["public_key_path"], expected_issuer=value["issuer_id"],
            expected_public_key_sha256=value["public_key_sha256"])
        return cls(value, registry)

    @staticmethod
    def session_key(native):return tuple(native[name] for name in ("boot_id", "process_ref", "session_id"))

    def emit(self, native):
        if (type(native.get("schema_version")) is not int or native["schema_version"] != 3 or native.get("producer") != c.PRODUCER
                or native.get("operation") not in OPERATIONS or native.get("boot_id") != self.enrollment["source_boot_id"]):
            raise ValueError("actual new V3 native service record required")
        key = self.session_key(native)
        if native["operation"] == "authentication" and native["result"] == "success":
            if key in self.authenticated:raise ValueError("duplicate actual TLS authentication")
            peer = native["peer_certificate_sha256"]
            if not isinstance(peer,str) or not c.HEX64.fullmatch(peer):raise ValueError("actual TLS fingerprint required")
            self.authenticated[key] = peer
        peer = self.authenticated.get(key)
        if native["operation"] != "authentication" and peer is None:raise ValueError("actual preceding peer authentication required")
        self.sequence += 1
        target, operation = self.enrollment["asset_id"], ACTION_MAP[native["operation"]]
        assessment = authz_module().assess_context(self.registry, peer_certificate_sha256=peer,
            asset_id=target, operation=operation, server_epoch=native["occurred_epoch"])
        envelope = {"schema_version":3, "producer":c.PRODUCER, "asset_id":self.enrollment["asset_id"],
            "producer_id":self.enrollment["producer_id"], "enrollment_canonical_sha256":c.sha(c.canonical(self.enrollment)),
            "worker_sequence":self.sequence, "native":native, "registry_reference":registry_reference(self.registry),
            "authenticator":{"method":"mutual_tls", "peer_certificate_sha256":peer, "server_session_id":native["session_id"],
                             "authentication_record_key":auth_key(native,peer) if peer else None},
            "operation_observation":{"asset_id":target, "operation":operation, "server_epoch":native["occurred_epoch"]},
            "producer_assessment":assessment.to_dict(),
            "selected_outgoing_certificate_sha256":self.selected_outgoing.get(key) if native["operation"] == "remote_connection" else None}
        self.sender(envelope)


def send(envelope):
    raw = (b"PRIORITY=6\nSYSLOG_IDENTIFIER="+c.IDENTIFIER.encode()+b"\nMESSAGE="+c.canonical(envelope)+b"\n")
    if len(raw) > MAX_RECORD:raise ValueError("bounded native V3 Journal record required")
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as channel:
        channel.settimeout(3);channel.connect("/run/systemd/journal/socket");channel.sendall(raw)
