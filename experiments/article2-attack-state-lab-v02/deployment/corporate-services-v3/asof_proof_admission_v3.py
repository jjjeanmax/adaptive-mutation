"""Causal native activity and separate, possibly delayed, origin lineage.

This module is a new admission subprotocol.  It never edits a V2 capture or an
old decision.  The raw-capture factory replays the existing independently
checked Journal/audit/authenticator/issuer/clock proofs; a serialized trust flag
cannot construct its protected types.  Expected input/profile pins must come
from the caller's protected enrollment/index, not from the capture itself.

Local child-session activity does not wait for knowledge of a physical actor.
A subsequently completed remote chain produces a context-only lineage update,
not a second activity or a replacement of the earlier observation.  All four
times (occurrence, raw acquisition, complete proof, coordinator admission) are
retained.  A caller supplies its separate, actual decision/processing time.

This implementation is explicitly offline replay. Its observer UUID is pinned
in enrollment and deterministically identifies the stream, so identical input
replays reproduce bytes. Live restart needs durable activation/checkpointing;
starting another in-memory coordinator is not recovery of a live observer.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import uuid


HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]
KIND = "native_proof_complete_event_v3"
ENROLLMENT_KIND = "protected_native_asof_admission_enrollment_v3"
_AUTHORITY = object()
_VERIFIERS = None
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_LEGACY_PINS = {
    "deployment/native-state-sensor-v2/native_v2_context.py": "1988b2b4de36163d6463336dfd254b923af97c291b2e444034b8cbc0fc2a31c0",
    "deployment/native-state-sensor-v2/native_v2_contract.py": "5de578a2eb9c0a9f440a24e484c9c455d05d053557f67160c961f70115e95d45",
    "authz_context.py": "d75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a",
}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


_MODULE_SHA = _sha(Path(__file__).read_bytes())


class AdmissionError(ValueError):
    """A fixed refusal code; the caller must preserve the original raw input."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _need(condition, reason):
    if not condition:
        raise AdmissionError(reason)


def _epoch(value):
    _need(type(value) in (int, float) and math.isfinite(value) and value >= 0,
          "invalid_reference_epoch")
    return float(value)


def _strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "duplicate_json_member")
            result[key] = value
        return result

    def invalid(_):
        raise AdmissionError("nonfinite_json_number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and all(ord(c) >= 32 for c in value)


def _registry_bytes(registry):
    return _canonical({"issuer_id": registry.issuer_id, "registry_id": registry.registry_id,
        "issued_epoch": registry.issued_epoch, "registry_sha256": registry.registry_sha256,
        "public_key_sha256": registry.public_key_sha256, "signature_sha256": registry.signature_sha256,
        "subjects": [[list(key), dict(value)] for key, value in sorted(registry.subjects.items())],
        "tickets": [{**dict(ticket), "scopes": [dict(scope) for scope in ticket["scopes"]]}
                    for ticket in registry.tickets]})


def _legacy():
    global _VERIFIERS
    for relative, expected in _LEGACY_PINS.items():
        _need(_sha((LAB / relative).read_bytes().replace(b"\r\n", b"\n")) == expected,
              "historical_verifier_source_changed")
    for directory in (LAB, LAB / "deployment/native-state-sensor-v2"):
        if str(directory) not in sys.path:
            sys.path.insert(0, str(directory))
    import native_v2_contract
    import native_v2_context
    import authz_context
    for module, relative in ((native_v2_contract, "deployment/native-state-sensor-v2/native_v2_contract.py"),
                             (native_v2_context, "deployment/native-state-sensor-v2/native_v2_context.py"),
                             (authz_context, "authz_context.py")):
        _need(Path(module.__file__).resolve() == (LAB / relative).resolve(),
              "historical_verifier_import_shadowed")
    _VERIFIERS = native_v2_contract, native_v2_context, authz_context
    return _VERIFIERS


class _Protected:
    __slots__ = ("_encoded", "_digest", "_authority")

    def __init__(self, record, *, _token=None):
        _need(_token is _AUTHORITY, "protected_source_factory_required")
        encoded = _canonical(record)
        object.__setattr__(self, "_encoded", encoded)
        object.__setattr__(self, "_digest", _sha(encoded))
        object.__setattr__(self, "_authority", _AUTHORITY)

    def __setattr__(self, name, value):
        raise AttributeError("protected admission is immutable")

    def authorized_record(self):
        _need(self._authority is _AUTHORITY and _sha(self._encoded) == self._digest,
              "protected_admission_modified")
        _need(_sha(Path(__file__).read_bytes()) == _MODULE_SHA,
              "admission_provider_changed_after_import")
        return _strict(self._encoded)


class NativeAdmissionEnrollmentV3(_Protected):
    """An externally pinned profile, never a capture-supplied policy."""


class AdmittedNativeEventV3(_Protected):
    """An immutable activity or a context-only lineage update."""


def verify_enrollment(profile, *, expected_profile_sha256):
    """Validate an explicit new profile whose digest was independently enrolled."""
    _need(_SHA.fullmatch(expected_profile_sha256 or "") is not None and
          _sha(_canonical(profile)) == expected_profile_sha256,
          "protected_profile_pin_mismatch")
    config = profile.get("native_asof_admission_v3") if isinstance(profile, dict) else None
    fields = {"schema_version", "kind", "run_id", "reference_clock_id", "run_origin_epoch",
              "source_boots", "provider_module_sha256", "observer_epoch_id", "max_pending_lineages",
              "max_total_events", "max_total_bytes", "lineage_ttl_s"}
    _need(isinstance(config, dict) and set(config) == fields and
          type(config["schema_version"]) is int and config["schema_version"] == 3 and config["kind"] == ENROLLMENT_KIND,
          "explicit_v3_enrollment_required")
    _need(_text(config["run_id"]) and _text(config["reference_clock_id"]) and _text(config["observer_epoch_id"]),
          "run_and_reference_clock_required")
    try:
        observer = uuid.UUID(config["observer_epoch_id"])
    except (ValueError, AttributeError):
        raise AdmissionError("invalid_observer_epoch_id") from None
    _need(observer.int > 0 and str(observer) == config["observer_epoch_id"],
          "invalid_observer_epoch_id")
    _epoch(config["run_origin_epoch"])
    _need(config["provider_module_sha256"] == _MODULE_SHA, "v3_provider_pin_mismatch")
    boots = config["source_boots"]
    _need(isinstance(boots, dict) and set(boots) == {"DMZ", "INTERNAL"} and
          all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{32}", v.replace("-", "")) for v in boots.values()),
          "explicit_source_boot_epochs_required")
    for name, maximum in (("max_pending_lineages", 10000), ("max_total_events", 100000),
                          ("max_total_bytes", 128 * 1024 * 1024)):
        _need(type(config[name]) is int and 1 <= config[name] <= maximum,
              "invalid_bounded_admission_capacity")
    _need(0 < _epoch(config["lineage_ttl_s"]) <= 3600,
          "invalid_lineage_ttl")
    _need(config["max_pending_lineages"] <= config["max_total_events"],
          "pending_capacity_exceeds_total")
    _legacy()
    return NativeAdmissionEnrollmentV3({"profile": profile, "profile_sha256": expected_profile_sha256},
                                       _token=_AUTHORITY)


class VerifiedNativeBatchV3:
    """Only the raw verifier can construct this; it exposes no mutable proof dict."""

    __slots__ = ("_encoded", "_digest", "_registry", "_authority")

    def __init__(self, record, registry, *, _token=None):
        _need(_token is _AUTHORITY, "protected_source_factory_required")
        encoded = _canonical(record)
        object.__setattr__(self, "_encoded", encoded)
        object.__setattr__(self, "_digest", _sha(encoded))
        object.__setattr__(self, "_registry", registry)
        object.__setattr__(self, "_authority", _AUTHORITY)

    def __setattr__(self, name, value):
        raise AttributeError("verified source batch is immutable")

    def _read(self):
        _need(self._authority is _AUTHORITY and _sha(self._encoded) == self._digest,
              "verified_source_batch_modified")
        value = _strict(self._encoded)
        _need(_sha(_registry_bytes(self._registry)) == value["registry_state_sha256"],
              "verified_registry_modified")
        return value


def verify_native_capture_v3(files, clock_raw, receipt_raw, clock_receipt_raw, enrollment, *,
                             expected_input_inventory_sha256):
    """Independently replay an explicitly enrolled V2 raw-source subprotocol.

    The V3 input kind is a new observer contract.  Original producer bytes,
    Journal/audit identifiers, source-clock mappings and first receipts stay
    unchanged.  This pure factory does not claim filesystem custody by itself:
    its expected inventory digest must be supplied by a protected collector.
    """
    _need(type(enrollment) is NativeAdmissionEnrollmentV3, "protected_enrollment_required")
    enrolled = enrollment.authorized_record()
    profile, config = enrolled["profile"], enrolled["profile"]["native_asof_admission_v3"]
    _need(isinstance(files, dict) and all(isinstance(k, str) and isinstance(v, bytes) for k, v in files.items()),
          "immutable_raw_source_bytes_required")
    _need(all(isinstance(x, bytes) for x in (clock_raw, receipt_raw, clock_receipt_raw)),
          "immutable_raw_source_bytes_required")
    expected_files = {"capture.json", "journal.jsonl", "audit.log", "native-enrollment.json",
                      "signed-registry.json", "issuer.pub", "context-enrollment.json"}
    _need(set(files) == expected_files and all(len(raw) <= 32 * 1024 * 1024 for raw in files.values())
          and sum(map(len, files.values())) <= 64 * 1024 * 1024 and
          0 < len(clock_raw) <= 65536 and 0 < len(receipt_raw) <= 262144 and
          0 < len(clock_receipt_raw) <= 65536, "raw_source_capacity_or_inventory_exceeded")
    inventory = {name: _sha(raw) for name, raw in files.items()}
    _need(not set(inventory) & {"clock.json", "receipt.json", "clock-receipt.json"},
          "reserved_source_artifact_name")
    inventory.update({"clock.json": _sha(clock_raw), "receipt.json": _sha(receipt_raw),
                      "clock-receipt.json": _sha(clock_receipt_raw)})
    _need(_SHA.fullmatch(expected_input_inventory_sha256 or "") is not None and
          _sha(_canonical(inventory)) == expected_input_inventory_sha256,
          "protected_input_inventory_pin_mismatch")
    v2, context, _ = _legacy()
    source = context.read_source(files, clock_raw, receipt_raw, profile, config["run_origin_epoch"])
    asset, boot = source.manifest["asset_id"], source.manifest["boot_id"]
    _need(boot.replace("-", "") == config["source_boots"][asset].replace("-", ""),
          "source_epoch_not_enrolled")
    clock_receipt = _strict(clock_receipt_raw)
    required = {"schema_version", "kind", "reference_clock_id", "asset_id", "boot_id", "clock_sha256",
                "reference_before_epoch", "reference_received_epoch", "qpc_duration_ns"}
    _need(isinstance(clock_receipt, dict) and set(clock_receipt) == required and
          type(clock_receipt["schema_version"]) is int and clock_receipt["schema_version"] == 1 and
          clock_receipt["kind"] == "independent_measured_clock_acquisition_r08b" and
          clock_receipt["reference_clock_id"] == config["reference_clock_id"] and
          clock_receipt["asset_id"] == asset and
          clock_receipt["boot_id"].replace("-", "") == boot.replace("-", "") and
          clock_receipt["clock_sha256"] == _sha(clock_raw), "independent_clock_receipt_mismatch")
    before = _epoch(clock_receipt["reference_before_epoch"])
    clock_received = _epoch(clock_receipt["reference_received_epoch"])
    duration = clock_receipt["qpc_duration_ns"]
    _need(type(duration) is int and duration >= 0 and before <= clock_received and
          abs(clock_received - before - duration / 1e9) <= .05,
          "clock_receipt_discontinuity")
    _need(all(_epoch(s["reference_after_epoch"]) <= clock_received for s in source.calibration["samples"]),
          "clock_samples_not_acquired_yet")
    receipt = _strict(receipt_raw)
    journal_received = _epoch(receipt["files"]["journal.jsonl"]["reference_received_epoch"])
    complete = max(source.received, clock_received)
    clock = v2.load_base("evidence.py").clock_calibration(source.calibration, asset, boot)
    proof_by_id = {row["event_id"]: row for row in source.proof if "event_id" in row}
    events = []
    for fact in source.facts:
        detail = source.envelopes_by_event[fact["event_id"]]
        key = detail["auth_key"]
        actual_auth = source.auth_by_session[key]
        peer = actual_auth["native"]["peer_certificate_sha256"]
        occurred = _epoch(fact["occurred_epoch"])
        _need(occurred + clock["uncertainty_s"] <= complete,
              "occurrence_interval_after_complete_proof")
        events.append({"fact": fact, "proof": proof_by_id[fact["event_id"]],
                       "actual_envelope": detail["envelope"],
                       "actual_authentication_ref": detail["actual_authentication_ref"],
                       "actual_issuer_sensor_id": detail["actual_issuer_sensor_id"],
                       "transport_certificate_sha256": peer,
                       "transport_assessment": detail["transport_assessment"].to_dict(),
                       "original_raw_journal_sha256": detail["original_raw_journal_sha256"],
                       "raw_receipt_epoch": journal_received, "proof_complete_epoch": complete,
                       "occurred_interval_lower_epoch": occurred - clock["uncertainty_s"],
                       "occurred_interval_upper_epoch": occurred + clock["uncertainty_s"]})
    record = {"schema_version": 3, "kind": "verified_native_capture_batch_v3",
              "profile_sha256": enrolled["profile_sha256"], "run_id": config["run_id"],
              "reference_clock_id": config["reference_clock_id"],
              "run_origin_epoch": config["run_origin_epoch"], "asset_id": asset, "boot_id": boot,
              "complete_epoch": complete, "registry_sha256": source.registry.registry_sha256,
              "registry_state_sha256": _sha(_registry_bytes(source.registry)),
              "registry_reference": v2.registry_reference(source.registry),
              "context_enrollment": source.context_enrollment, "events": events,
              "input_inventory_sha256": expected_input_inventory_sha256,
              "source_manifest_sha256": source.manifest_sha,
              "source_receipt_sha256": _sha(receipt_raw), "clock_sha256": _sha(clock_raw),
              "clock_receipt_sha256": _sha(clock_receipt_raw)}
    return VerifiedNativeBatchV3(record, source.registry, _token=_AUTHORITY)


@dataclass(frozen=True)
class _Stored:
    event_raw: bytes
    batch_raw: bytes
    registry: object
    registry_state_sha256: str

    def event(self):
        return _strict(self.event_raw)

    def batch(self):
        return _strict(self.batch_raw)


class NativeAsOfAdmission:
    """One bounded, monotonic coordinator with separately sequenced updates.

    Total run capacity is a hard stop, not silent cache eviction.  Callers must
    keep the raw source and mark the unprocessed suffix unknown after a fatal
    exception.  Pending-lineage TTL/capacity changes only lineage availability;
    they never discard an independently verified child activity.
    """

    def __init__(self, enrollment, *, mode="offline_replay"):
        _need(type(enrollment) is NativeAdmissionEnrollmentV3, "protected_enrollment_required")
        _need(mode == "offline_replay", "live_observer_requires_durable_epoch_activation_or_full_checkpoint")
        self._enrolled = enrollment.authorized_record()
        self._config = self._enrolled["profile"]["native_asof_admission_v3"]
        self.admission_stream_id = "native-admission-stream-v3-" + _sha(_canonical({
            "profile_sha256": self._enrolled["profile_sha256"],
            "observer_epoch_id": self._config["observer_epoch_id"],
            "provider_module_sha256": _MODULE_SHA}))
        self._mode = mode
        self._sequence = 0
        self._watermark = self._config["run_origin_epoch"]
        self._stored = {}
        self._registries = {}
        self._pending = {}
        self._lineages = {}
        self._session_index = {}
        self._remote_index = {}
        self._child_index = {}
        self._unavailable = []
        self._bytes = 0
        self._halted = False

    def _fatal(self, reason):
        self._halted = True
        raise AdmissionError(reason)

    def _now(self, value):
        _need(not self._halted, "admission_stream_halted")
        value = _epoch(value)
        if value < self._watermark:
            self._fatal("coordinator_reference_clock_regression")
        self._watermark = value
        return value

    def _base_record(self, stored, *, kind, complete, at, event_id):
        event, batch = stored.event(), stored.batch()
        fact = event["fact"]
        selector = {"namespace": "native_verified_transport_session_v3",
                    "issuer_sensor_id": event["actual_issuer_sensor_id"],
                    "server_session_id": fact["session_id"],
                    "transport_certificate_sha256": event["transport_certificate_sha256"]}
        _need(self._sequence < 3 * self._config["max_total_events"],
              "admission_sequence_capacity_exceeded")
        self._sequence += 1
        producer = {"asset_id": fact["asset_id"], "boot_id": fact["boot_id"],
                    "process_ref": fact["process_ref"], "execution_unit": fact["execution_unit"]}
        return {"schema_version": 3, "kind": KIND, "record_type": kind,
                "admission_stream_id": self.admission_stream_id,
                "admission_mode": self._mode,
                "admission_sequence": self._sequence, "event_id": event_id,
                "public_entity_id": "native-entity-v3-" + _sha(_canonical(selector)),
                "server_session_id": fact["session_id"], "target_scope_id": fact["asset_id"],
                "source_epoch": {"asset_id": fact["asset_id"], "boot_id": fact["boot_id"],
                                 "producer_id": "verified-worker-" + _sha(_canonical(producer))},
                "reference_clock_id": batch["reference_clock_id"], "run_id": batch["run_id"],
                "run_origin_epoch": batch["run_origin_epoch"],
                "occurred_epoch": fact["occurred_epoch"],
                "occurred_interval_lower_epoch": event["occurred_interval_lower_epoch"],
                "occurred_interval_upper_epoch": event["occurred_interval_upper_epoch"],
                "raw_receipt_epoch": event["raw_receipt_epoch"],
                "proof_complete_epoch": complete, "admitted_at_epoch": at,
                "age_at_admission_s": at - fact["occurred_epoch"],
                "physical_client_agent_proved": False,
                "provider_module_sha256": _MODULE_SHA}

    def _activity(self, stored, now):
        event, batch = stored.event(), stored.batch()
        fact = event["fact"]
        record = self._base_record(stored, kind="activity", complete=event["proof_complete_epoch"],
                                   at=now, event_id=fact["event_id"])
        direct = fact["asset_id"] == "DMZ"
        record["origin_attribution"] = {
            "status": "verified_direct_session" if direct else "unresolved",
            "origin_server_session_id": fact["session_id"] if direct else None,
            "origin_authentication_ref": event["actual_authentication_ref"] if direct else None,
            "chain_event_ids": [], "physical_client_agent_proved": False}
        record["payload"] = {"native_fact": fact, "native_kernel_proof": event["proof"],
                             "transport_authentication_ref": event["actual_authentication_ref"],
                             "transport_certificate_sha256": event["transport_certificate_sha256"],
                             "transport_assessment": event["transport_assessment"],
                             "source_manifest_sha256": batch["source_manifest_sha256"],
                             "input_inventory_sha256": batch["input_inventory_sha256"],
                             "source_receipt_sha256": batch["source_receipt_sha256"],
                             "clock_sha256": batch["clock_sha256"],
                             "clock_receipt_sha256": batch["clock_receipt_sha256"],
                             "producer_id_semantics": "derived_verified_server_boot_process_identity",
                             "benign_intent_proved": False}
        return AdmittedNativeEventV3(record, _token=_AUTHORITY)

    def _matching_chains(self, child):
        target = child.event()["fact"]
        candidates = []
        fields = ("connection_id", "auth_session_id", "source_asset_id", "target_asset_id")
        group = [self._stored[i] for i in self._session_index[self._session_key(target)]]
        authenticated = [item for item in group if item.event()["fact"]["operation"]
                         in {"remote_authentication", "remote_session_open"}]
        remote_key = self._receiver_key(target)
        if remote_key is None:
            return []
        for remote_id in self._remote_index.get(remote_key, ()):
            remote = self._stored[remote_id]
            remote_event, remote_batch = remote.event(), remote.batch()
            fact = remote_event["fact"]
            if fact["asset_id"] != "DMZ" or fact["operation"] != "remote_connection":
                continue
            execution = [self._stored[i] for i in self._session_index[self._session_key(fact)]
                         if self._stored[i].event()["fact"]["operation"] == "execution_context"
                         and self._stored[i].event()["fact"]["result"] == "success"]
            if (len(authenticated) != 2 or {x.event()["fact"]["operation"] for x in authenticated}
                    != {"remote_authentication", "remote_session_open"} or len(execution) != 1):
                continue
            if any(any(x.event()["fact"].get(k) != fact.get(k) for k in fields) for x in authenticated):
                continue
            actor = remote_event["transport_certificate_sha256"]
            peer = child.event()["transport_certificate_sha256"]
            mappings = [row for row in remote_batch["context_enrollment"]["outgoing_credentials"]
                        if row["peer_certificate_sha256"] == actor]
            if (len(mappings) != 1 or mappings[0]["certificate_sha256"] != peer or
                    remote_event["actual_envelope"]["selected_outgoing_certificate_sha256"] != peer):
                continue
            for item in (remote, child):
                if _sha(_registry_bytes(item.registry)) != item.registry_state_sha256:
                    self._fatal("verified_registry_modified")
            authz = _VERIFIERS[2]
            origin = authz.assess_context(remote.registry, peer_certificate_sha256=actor,
                asset_id="DMZ", operation="open_session",
                server_epoch=remote_event["actual_envelope"]["native"]["occurred_epoch"])
            target_context = authz.assess_context(child.registry, peer_certificate_sha256=actor,
                asset_id=target["asset_id"], operation=self._action(target),
                server_epoch=child.event()["actual_envelope"]["native"]["occurred_epoch"])
            if (not origin.available or not target_context.available or
                    origin.to_dict()["principal_id"] != target_context.to_dict()["principal_id"]):
                continue
            support = [execution[0], remote, *authenticated, child]
            candidates.append({"origin": remote, "assessment": target_context.to_dict(),
                               "support": support,
                               "complete": max(x.event()["proof_complete_epoch"] for x in support)})
        return candidates

    @staticmethod
    def _session_key(fact):
        return tuple(fact[k] for k in ("asset_id", "boot_id", "process_ref", "session_id"))

    def _receiver_key(self, fact):
        group = [self._stored[i].event()["fact"] for i in self._session_index[self._session_key(fact)]]
        auth = [row for row in group if row["operation"] in
                {"remote_authentication", "remote_session_open"}]
        if len(auth) != 2 or {row["operation"] for row in auth} != {"remote_authentication", "remote_session_open"}:
            return None
        fields = ("connection_id", "auth_session_id", "source_asset_id", "target_asset_id")
        keys = [tuple(row.get(k) for k in fields) for row in auth]
        if None in keys[0] or keys[0] != keys[1]:
            return None
        return keys[0]

    def _index(self, identifier):
        fact = self._stored[identifier].event()["fact"]
        self._session_index.setdefault(self._session_key(fact), []).append(identifier)
        keys = ("connection_id", "auth_session_id", "source_asset_id", "target_asset_id")
        key = tuple(fact.get(k) for k in keys)
        if fact["operation"] == "remote_connection" and fact["asset_id"] == "DMZ":
            self._remote_index.setdefault(key, []).append(identifier)

    def _refresh_child_index(self, new):
        sessions = {self._session_key(self._stored[i].event()["fact"]) for i, _ in new
                    if self._stored[i].event()["fact"]["asset_id"] == "INTERNAL"}
        for session in sessions:
            identifiers = self._session_index[session]
            key = self._receiver_key(self._stored[identifiers[0]].event()["fact"])
            if key is not None:
                self._child_index.setdefault(key, set()).update(identifiers)

    def _check_previously_published_lineages(self, new):
        # A later competing valid chain cannot silently change an association
        # already published at an earlier watermark. Halt future admission;
        # the caller records unknown from this callback, keeping old decisions.
        affected = set()
        fields = ("connection_id", "auth_session_id", "source_asset_id", "target_asset_id")
        for identifier, _ in new:
            fact = self._stored[identifier].event()["fact"]
            if fact["asset_id"] == "INTERNAL":
                key = self._receiver_key(fact)
                if key is not None:
                    affected.add(key)
            elif fact["operation"] == "remote_connection":
                affected.add(tuple(fact.get(k) for k in fields))
            elif fact["operation"] == "execution_context":
                for other_id in self._session_index[self._session_key(fact)]:
                    other = self._stored[other_id].event()["fact"]
                    if other["operation"] == "remote_connection":
                        affected.add(tuple(other.get(k) for k in fields))
        for key in affected:
            for identifier in self._child_index.get(key, ()):
                if identifier not in self._lineages:
                    continue
                chains = self._matching_chains(self._stored[identifier])
                if len(chains) != 1:
                    self._fatal("conflicting_late_origin_lineage")
                support = sorted({x.event()["fact"]["event_id"] for x in chains[0]["support"]})
                if support != self._lineages[identifier]["chain_event_ids"]:
                    self._fatal("conflicting_late_origin_lineage")

    @staticmethod
    def _action(fact):
        mapping = {"execution_context": "open_session", "discovery_action": "inventory",
                   "remote_connection": "remote_inventory", "remote_authentication": "open_session",
                   "remote_session_open": "open_session", "collection_action": "read_fixture"}
        return mapping[fact["operation"]]

    def _lineage_update(self, stored, chain, now):
        event, target = stored.event(), stored.event()["fact"]
        origin = chain["origin"].event()
        support_ids = sorted({x.event()["fact"]["event_id"] for x in chain["support"]})
        identifier = "lineage-v3-" + _sha(_canonical({"subject": target["event_id"], "support": support_ids}))
        record = self._base_record(stored, kind="lineage_update", complete=chain["complete"],
                                   at=now, event_id=identifier)
        record["origin_attribution"] = {"status": "verified_remote_session_lineage",
            "origin_server_session_id": origin["fact"]["session_id"],
            "origin_authentication_ref": origin["actual_authentication_ref"],
            "chain_event_ids": support_ids, "physical_client_agent_proved": False}
        record["payload"] = {"native_fact": None, "subject_event_id": target["event_id"],
                             "context_only": True, "counts_as_activity": False,
                             "origin_assessment": chain["assessment"],
                             "original_activity_raw_receipt_epoch": event["raw_receipt_epoch"],
                             "support_input_inventory_sha256": sorted({x.batch()["input_inventory_sha256"]
                                                                      for x in chain["support"]})}
        return AdmittedNativeEventV3(record, _token=_AUTHORITY)

    def _advance_lineages(self, now):
        output = []
        for identifier in list(self._pending):
            stored = self._stored[identifier]
            deadline = self._pending[identifier]
            if now > deadline:
                self._unavailable.append({"event_id": identifier, "reason": "lineage_ttl_expired",
                    "known_at_epoch": now, "raw_receipt_epoch": stored.event()["raw_receipt_epoch"],
                    "activity_already_admitted": True})
                del self._pending[identifier]
                continue
            chains = self._matching_chains(stored)
            if len(chains) > 1:
                self._unavailable.append({"event_id": identifier, "reason": "ambiguous_origin_lineage",
                    "known_at_epoch": now, "raw_receipt_epoch": stored.event()["raw_receipt_epoch"],
                    "activity_already_admitted": True})
                del self._pending[identifier]
            elif len(chains) == 1:
                update = self._lineage_update(stored, chains[0], now)
                output.append(update)
                self._lineages[identifier] = update.authorized_record()["origin_attribution"]
                del self._pending[identifier]
        return output

    def ingest(self, batch, *, admitted_at_epoch):
        """Process one already-acquired verified batch at an actual callback time."""
        _need(type(batch) is VerifiedNativeBatchV3, "verified_native_batch_required")
        value = batch._read()
        _need(value["profile_sha256"] == self._enrolled["profile_sha256"] and
              value["run_id"] == self._config["run_id"] and
              value["reference_clock_id"] == self._config["reference_clock_id"],
              "mixed_run_clock_or_profile")
        _need(value["complete_epoch"] <= _epoch(admitted_at_epoch), "source_proof_not_received_yet")
        now = self._now(admitted_at_epoch)
        # Expiration is evaluated before a late origin can resolve old lineage.
        output = self._advance_lineages(now)
        common = {key: value[key] for key in value if key != "events"}
        batch_raw = _canonical(common)
        new = []
        for event in value["events"]:
            identifier = event["fact"]["event_id"]
            event_raw = _canonical(event)
            old = self._stored.get(identifier)
            if old is not None:
                # Receipt metadata can be repeated by a prefix; it cannot move
                # the already frozen first proof or create another activity.
                stable = lambda x: {k: v for k, v in x.items()
                                    if k not in {"raw_receipt_epoch", "proof_complete_epoch"}}
                if stable(old.event()) != stable(event):
                    self._fatal("conflicting_native_event_replay")
                continue
            new.append((identifier, event_raw))
        if len(self._stored) + len(new) > self._config["max_total_events"]:
            self._fatal("total_native_event_capacity_exceeded")
        registry_key = value["registry_state_sha256"]
        registry_bytes = 0 if registry_key in self._registries or not new else len(_registry_bytes(batch._registry))
        if self._bytes + registry_bytes + sum(len(raw) + len(batch_raw) for _, raw in new) > self._config["max_total_bytes"]:
            self._fatal("total_native_bytes_capacity_exceeded")
        if new and registry_key not in self._registries:
            self._registries[registry_key] = batch._registry
            self._bytes += registry_bytes
        for identifier, event_raw in new:
            stored = _Stored(event_raw, batch_raw, self._registries[registry_key], registry_key)
            self._stored[identifier] = stored
            self._bytes += len(event_raw) + len(batch_raw)
            self._index(identifier)
        self._refresh_child_index(new)
        self._check_previously_published_lineages(new)
        # All same-batch support is present before any activity is emitted.
        for identifier, _ in new:
            stored = self._stored[identifier]
            output.append(self._activity(stored, now))
            if stored.event()["fact"]["asset_id"] == "INTERNAL":
                chains = self._matching_chains(stored)
                if len(chains) == 1:
                    update = self._lineage_update(stored, chains[0], now)
                    output.append(update)
                    self._lineages[identifier] = update.authorized_record()["origin_attribution"]
                elif len(chains) > 1:
                    self._unavailable.append({"event_id": identifier, "reason": "ambiguous_origin_lineage",
                        "known_at_epoch": now, "raw_receipt_epoch": stored.event()["raw_receipt_epoch"],
                        "activity_already_admitted": True})
                elif len(self._pending) >= self._config["max_pending_lineages"]:
                    self._unavailable.append({"event_id": identifier, "reason": "lineage_capacity_exceeded",
                        "known_at_epoch": now, "raw_receipt_epoch": stored.event()["raw_receipt_epoch"],
                        "activity_already_admitted": True})
                else:
                    self._pending[identifier] = stored.event()["proof_complete_epoch"] + self._config["lineage_ttl_s"]
        output.extend(self._advance_lineages(now))
        return tuple(output)

    def advance(self, *, admitted_at_epoch):
        """Age pending lineage only; it creates no idle observation or q0 fact."""
        return tuple(self._advance_lineages(self._now(admitted_at_epoch)))

    def unavailable_inventory(self):
        """Detached retained refusals and currently unresolved origin candidates."""
        result = list(self._unavailable)
        for identifier, deadline in self._pending.items():
            event = self._stored[identifier].event()
            result.append({"event_id": identifier, "reason": "origin_lineage_not_yet_complete",
                           "raw_receipt_epoch": event["raw_receipt_epoch"],
                           "local_proof_complete_epoch": event["proof_complete_epoch"],
                           "deadline_epoch": deadline, "activity_already_admitted": True})
        return _strict(_canonical(result))

    def summary(self):
        return {"kind": "bounded_native_asof_admission_summary_v3",
                "admission_stream_id": self.admission_stream_id,
                "admission_mode": self._mode,
                "live_inference_or_restart_recovery_proved": False,
                "last_admission_sequence": self._sequence,
                "stored_native_events": len(self._stored), "stored_bytes": self._bytes,
                "pending_lineages": len(self._pending), "resolved_lineages": len(self._lineages),
                "retained_unavailable": len(self._unavailable), "halted": self._halted,
                "healthy_idle_proved": False, "benign_intent_proved": False}
