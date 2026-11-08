"""Formal holder paths for the unchanged D native client; no actions on import.

The caller must authenticate the complete formal request and material receipts.
This adapter checks their metadata against the existing cohort and preserves
the D operations, timers, clocks and host checks. It never creates or copies a
key, provisions an actor, activates a source, or authorizes formal collection.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys

import native_development_client_v4d as client
from operator_contract import Refused

HERE = Path(__file__).resolve().parent
COHORT = HERE.parent / "corporate-cohort-v4"
if str(COHORT) not in sys.path:
    sys.path.insert(0, str(COHORT))
import formal_actor_provisioning_v4 as formal

CLIENT_SHA = "67eb4cb1010f0af4c06cb6125e21a3d927aeb96f859bbfc4238fd5a628671803"
FORMAL_SHA = "d9fc192e08675f1bf1fb6e765bd415803d6cc87d75d45c3ab0fe1c7355322d0f"
ROOT = PurePosixPath("/home/lab02/.config/lab02-corporate-formal-v4")
KIND = "formal_native_holder_reservation_v4"
CONTRACT_FIELDS = {
    "schema_version", "kind", "plan_id", "partition", "actor_id", "component_id",
    "principal", "certificate_DER_sha256", "public_key_sha256",
    "public_material_receipt_raw_sha256", "request_canonical_sha256",
    "bindings_canonical_sha256", "holder",
}


def _need(value, reason):
    if not value:
        raise Refused(reason)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _pins():
    for module, path, digest in (
        (client, HERE / "native_development_client_v4d.py", CLIENT_SHA),
        (formal, COHORT / "formal_actor_provisioning_v4.py", FORMAL_SHA),
    ):
        _need(Path(module.__file__).resolve() == path and _sha(path.read_bytes()) == digest,
              "frozen_formal_client_dependency_changed")
    _need(formal.BASE.as_posix() == ROOT.as_posix(), "formal_provisioner_namespace_changed")


@dataclass(frozen=True)
class FormalNativeClientReservationV4(client.NativeClientReservationV4d):
    formal_contract_raw: bytes = field(default=b"", repr=False)
    formal_contract_sha256: str = ""

    def _contract(self):
        _need(type(self.formal_contract_raw) is bytes and len(self.formal_contract_raw) <= 4096 and
              _sha(self.formal_contract_raw) == self.formal_contract_sha256,
              "root_pinned_formal_reservation_contract_required")
        value = formal.planner.strict(self.formal_contract_raw)
        _need(type(value) is dict and set(value) == CONTRACT_FIELDS and
              formal.canonical(value) == self.formal_contract_raw,
              "closed_canonical_formal_reservation_contract_required")
        _need(type(value["schema_version"]) is int and value["schema_version"] == 1 and
              value["kind"] == KIND and value["partition"] in formal.PARTS and value["holder"] == "USERS",
              "formal_partition_and_holder_required_DEV_forbidden")
        for name in ("plan_id", "actor_id", "component_id"):
            formal.planner.identifier(value[name])
        for name in ("certificate_DER_sha256", "public_key_sha256", "public_material_receipt_raw_sha256",
                     "request_canonical_sha256", "bindings_canonical_sha256"):
            formal.planner.pin(value[name])
        _need(all(value[name] == getattr(self, name) for name in
                  ("actor_id", "component_id", "principal", "certificate_DER_sha256", "public_key_sha256")),
              "formal_reservation_actor_material_or_component_graft")
        return value

    @property
    def credentials_directory(self):
        value = self._contract()
        return (ROOT / value["plan_id"] / value["partition"] / value["actor_id"]).as_posix()

    def validate(self):
        super().validate()
        self._contract()
        return self


def reservation_from_actual_part(cohort, request, bindings, *, expected_request_canonical_sha256,
        expected_bindings_canonical_sha256, actor_id, run_id, source_receipt_sha256,
        actions=("inventory", "remote_inventory", "remote_inventory", "remote_read_fixture", "remote_read_fixture"),
        interval_seconds=2.1):
    """Check complete public part metadata; receipt authenticity is external TCB."""
    _pins()
    _need(_sha(formal.canonical(request)) == expected_request_canonical_sha256,
          "root_pinned_complete_formal_request_required")
    formal.validate_actual_part_bindings(cohort, request, bindings,
        expected_bindings_canonical_sha256=expected_bindings_canonical_sha256)
    actor = next((a for a in request["actors"] if a["actor_id"] == actor_id), None)
    _need(actor is not None and actor["channel"] == "native", "reserved_formal_native_actor_required")
    binding = next(b for b in bindings if b["actor_id"] == actor_id)
    value = {
        "schema_version": 1, "kind": KIND, "plan_id": request["plan_id"], "partition": request["partition"],
        "actor_id": actor_id, "component_id": actor["component_id"], "principal": binding["actual_principal"],
        "certificate_DER_sha256": binding["native_certificate_sha256"],
        "public_key_sha256": binding["native_public_key_sha256"],
        "public_material_receipt_raw_sha256": binding["public_receipt_raw_sha256"],
        "request_canonical_sha256": expected_request_canonical_sha256,
        "bindings_canonical_sha256": expected_bindings_canonical_sha256, "holder": binding["holder"],
    }
    raw = formal.canonical(value)
    return FormalNativeClientReservationV4(
        actor_id=actor_id, principal=value["principal"], certificate_DER_sha256=value["certificate_DER_sha256"],
        public_key_sha256=value["public_key_sha256"], run_id=run_id, component_id=value["component_id"],
        source_receipt_sha256=source_receipt_sha256, actions=actions, interval_seconds=interval_seconds,
        formal_contract_raw=raw, formal_contract_sha256=_sha(raw)).validate()


def _reservation(value):
    _pins()
    _need(type(value) is FormalNativeClientReservationV4, "explicit_formal_reservation_required_DEV_forbidden")
    return value.validate()


def build_client_program(reservation, boot_id, nonce):
    return client.build_client_program(_reservation(reservation), boot_id, nonce)


class FormalNativeDevelopmentClientV4(client.NativeDevelopmentClientV4d):
    """Inherited D execution/cleanup; only the reservation namespace is new."""
    def __init__(self, eve_ssh, reservation, *args, **kwargs):
        super().__init__(eve_ssh, _reservation(reservation), *args, **kwargs)

    def start(self):
        _reservation(self.reservation)
        return super().start()
