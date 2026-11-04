"""Actual authenticator-backed native-v2 envelope; producer flags are claims only."""
import json
import socket
import sys

from native_v2_contract import (CONFIG, IDENTIFIER, LAB, MAX_RECORD, PRODUCER, action, auth_key,
                             registry_reference, secure_file, strict_json, validate_enrollment)

if (LAB / "authz_context.py").is_file() and str(LAB) not in sys.path:sys.path.insert(0, str(LAB))
import authz_context


class ContextEmitter:
    def __init__(self, enrollment, registry, *, sender=None):
        self.enrollment = validate_enrollment(enrollment)
        if (not isinstance(registry, authz_context.AuthorizationRegistry)
                or registry.issuer_id != self.enrollment["issuer_id"]
                or registry.public_key_sha256 != self.enrollment["public_key_sha256"]):
            raise ValueError("native-v2 producer requires its verified pinned issuer registry")
        self.registry = registry
        self.authenticated = {}
        self.selected_outgoing = {}
        self.sender = send if sender is None else sender

    @classmethod
    def protected(cls):
        raw, _ = secure_file(CONFIG)
        value = validate_enrollment(strict_json(raw))
        registry = authz_context.load_registry(value["registry_path"], value["public_key_path"],
            expected_issuer=value["issuer_id"], expected_public_key_sha256=value["public_key_sha256"])
        return cls(value, registry)

    @staticmethod
    def session_key(native):
        return tuple(native[key] for key in ("boot_id", "process_ref", "session_id"))

    def emit(self, native):
        key = self.session_key(native)
        if native["operation"] == "authentication" and native["result"] == "success":
            if key in self.authenticated:raise ValueError("duplicate actual authentication outcome")
            # This field comes solely from the pinned service's successful
            # SSL peer verification/getpeercert(DER), never a request/header.
            self.authenticated[key] = native["peer_certificate_sha256"]
        peer = self.authenticated.get(key)
        target, operation = action(native, self.enrollment["asset_id"])
        assessment = authz_context.assess_context(self.registry, peer_certificate_sha256=peer,
            asset_id=target, operation=operation, server_epoch=native["occurred_epoch"])
        envelope = {"schema_version": 2, "producer": PRODUCER, "asset_id": self.enrollment["asset_id"],
                    "native": native, "registry_reference": registry_reference(self.registry),
                    "authenticator": {"method": "mutual_tls", "peer_certificate_sha256": peer,
                        "server_session_id": native["session_id"], "authentication_record_key": auth_key(native, peer) if peer else None},
                    "operation_observation": {"asset_id": target, "operation": operation,
                                               "server_epoch": native["occurred_epoch"]},
                    "producer_assessment": assessment.to_dict(),
                    "selected_outgoing_certificate_sha256": self.selected_outgoing.get(key) if native["operation"] == "remote_connection" else None}
        self.sender(envelope)


def send(envelope):
    raw = ("PRIORITY=6\nSYSLOG_IDENTIFIER=" + IDENTIFIER + "\nMESSAGE=" +
           json.dumps(envelope, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    if len(raw) > MAX_RECORD:raise ValueError("native-v2 Journal envelope exceeds its bound")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(3); channel.connect("/run/systemd/journal/socket"); channel.sendall(raw)
