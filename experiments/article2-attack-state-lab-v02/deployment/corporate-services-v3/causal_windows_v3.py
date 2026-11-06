"""Prospective fixed-clock windows of protected V3 admissions.

This module schedules positive activity and public context updates. It does
not fit an estimator, label benign sessions, infer a physical attacker, or
reinterpret the immutable r08b occurrence-window replay.
"""
from __future__ import annotations

from collections import Counter
import copy
from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR
import hashlib
import json
import math
from pathlib import Path
import sys


KIND = "causal_positive_admission_window_v3"
CONTEXT_KIND = "causal_public_context_update_window_v3"
_WINDOW_TOKEN = object()
_FACT_FIELDS = {"native_proof_complete_event_v3": ("native", "native_fact"),
                "native_delegated_positive_proof_complete_event_v3a": ("native_delegated", "native_fact"),
                "api_proof_complete_event_v3": ("api", "api_fact")}


def _bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _time(value):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError("finite nonnegative reference-clock time required")
    return Decimal(str(value))


def _token(value):
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise ValueError("bounded nonempty public identifier required")
    return value


def _protected_record(value):
    # The source boundary never accepts a dict asserting its own provenance.
    from asof_proof_admission_v3 import AdmittedNativeEventV3
    from api_capture_admission_v3 import AdmittedAPIEventV3
    authorities = {AdmittedNativeEventV3: "native_proof_complete_event_v3",
                   AdmittedAPIEventV3: "api_proof_complete_event_v3"}
    # The new provider has its own explicit contract and sealed authority.
    # An actual admitted object implies its defining module is already loaded;
    # API-only consumers need not install or import a native service package.
    delegated = sys.modules.get("evidence_v3")
    delegated_path = Path(__file__).resolve().parents[1] / "native-state-sensor-v3/evidence_v3.py"
    if (delegated is not None and getattr(delegated, "__file__", None) is not None
            and Path(delegated.__file__).resolve() == delegated_path):
        authority = getattr(delegated, "AdmittedNativeDelegatedEventV3", None)
        if isinstance(authority, type):
            authorities[authority] = "native_delegated_positive_proof_complete_event_v3a"
    expected_kind = authorities.get(type(value))
    if expected_kind is None:
        raise ValueError("protected V3 source admission required")
    record = value.authorized_record()
    if record.get("kind") != expected_kind:
        raise ValueError("protected authority cannot change its source family")
    return record


@dataclass(frozen=True, slots=True)
class CausalWindowV3:
    _raw: bytes
    _sha256: str
    _capability: object

    def as_record(self):
        if (self._capability is not _WINDOW_TOKEN or type(self._raw) is not bytes
                or hashlib.sha256(self._raw).hexdigest() != self._sha256):
            raise ValueError("immutable scheduler-created window required")
        return json.loads(self._raw)


class CausalAdmissionWindowsV3:
    """Single-consumer ordered admission stream, fixed predeclared tick origin.

    `pipeline_observed_epoch` is the actual scheduler callback receipt, not a
    source occurrence or retrospectively reconstructed first availability.
    `advance` is called by the independent reference-clock timer. A late call
    reports emission lag and never claims its old scheduled state is current.
    """

    def __init__(self, *, run_id, run_origin_epoch, reference_clock_id,
                 window_seconds=2.0, max_open_windows=8192,
                 max_active_entities=4096, max_buffered_admissions=100000,
                 max_admission_streams=256, max_source_epochs=1024,
                 mode="offline_replay"):
        if mode != "offline_replay":
            raise ValueError("live windowing requires a separately validated durable checkpoint contract")
        if type(window_seconds) not in (int, float) or window_seconds not in (0.2, 1.0, 2.0):
            raise ValueError("explicit supported fixed window width required")
        capacities = (max_open_windows, max_active_entities,
                      max_buffered_admissions, max_admission_streams, max_source_epochs)
        if any(type(v) is not int or v < 1 for v in capacities):
            raise ValueError("positive bounded capacities required")
        self.origin = _time(run_origin_epoch)
        self.run_id = _token(run_id)
        self.clock = _token(reference_clock_id)
        self.mode = mode
        self.width = _time(window_seconds)
        (self.max_windows, self.max_entities, self.max_events,
         self.max_streams, self.max_epochs) = capacities
        self._watermark = self.origin
        self._last_observed = self.origin
        self._open = {}
        self._entity_refs = Counter()
        self._open_ids = set()
        self._sequences = {}
        self._epoch_bindings = {}
        self._buffered = 0
        self._refusals = Counter()

    def _refuse(self, reason, event_id):
        self._refusals[reason] += 1
        return {"accepted": False, "reason": reason, "event_id": event_id,
                "source_deletion_authorized": False,
                "missing_activity_is_benign_or_idle": False}

    def ingest(self, admission, *, pipeline_observed_epoch):
        record = _protected_record(admission)
        if type(record.get("schema_version")) is not int or record.get("schema_version") != 3 or record.get("kind") not in _FACT_FIELDS:
            raise ValueError("wrong protected V3 admission schema")
        if record.get("admission_mode") != self.mode:
            raise ValueError("offline and live admission modes cannot be relabelled")
        source_family, fact_field = _FACT_FIELDS[record["kind"]]
        event_id = _token(record.get("event_id"))
        record_type = record.get("record_type")
        if record_type not in {"activity", "lineage_update"}:
            raise ValueError("activity/context distinction required")
        public_identity = tuple(_token(record.get(k)) for k in
                                ("public_entity_id", "server_session_id", "target_scope_id"))
        if (record.get("run_id") != self.run_id
                or record.get("reference_clock_id") != self.clock
                or _time(record.get("run_origin_epoch")) != self.origin):
            raise ValueError("different run or reference clock cannot be merged")
        epoch = record.get("source_epoch")
        if not isinstance(epoch, dict) or set(epoch) != {"asset_id", "boot_id", "producer_id"}:
            raise ValueError("exact verified source epoch required")
        epoch_key = (record["kind"], *( _token(epoch[k]) for k in
                     ("asset_id", "boot_id", "producer_id")))
        source_event_key = (*epoch_key, event_id)
        # An opaque SID is scoped to its actual issuer. A restart is not a
        # session-continuity proof, even when the same text is reused.
        entity = (source_family, *epoch_key[1:], *public_identity)
        stream = _token(record.get("admission_stream_id"))
        sequence = record.get("admission_sequence")
        if type(sequence) is not int or sequence < 1:
            raise ValueError("protected positive admission sequence required")
        observed = _time(pipeline_observed_epoch)
        occurrence = _time(record.get("occurred_epoch"))
        lower = _time(record.get("occurred_interval_lower_epoch"))
        upper = _time(record.get("occurred_interval_upper_epoch"))
        raw = _time(record.get("raw_receipt_epoch"))
        complete = _time(record.get("proof_complete_epoch"))
        admitted = _time(record.get("admitted_at_epoch"))
        if not (lower <= occurrence <= upper and occurrence <= raw <= complete <= admitted <= observed):
            raise ValueError("original occurrence/proof/receipt chronology violated")
        if observed < self._watermark or observed < self._last_observed:
            return self._refuse("pipeline_receipt_would_backdate_closed_history", event_id)
        self._last_observed = observed
        bound_stream = self._epoch_bindings.get(epoch_key)
        if bound_stream is not None and bound_stream != stream:
            return self._refuse("observer_stream_replaced_existing_source_epoch", event_id)
        if epoch_key not in self._epoch_bindings and len(self._epoch_bindings) >= self.max_epochs:
            return self._refuse("source_epoch_capacity_exhausted", event_id)
        previous = self._sequences.get(stream, 0)
        if sequence <= previous:
            return self._refuse("admission_sequence_replay_or_regression", event_id)
        if source_event_key in self._open_ids:
            return self._refuse("source_event_repeated_in_open_history", event_id)
        if stream not in self._sequences and len(self._sequences) >= self.max_streams:
            return self._refuse("admission_stream_capacity_exhausted", event_id)
        index = int(((observed - self.origin) / self.width).to_integral_value(rounding=ROUND_FLOOR))
        if index < 0:
            return self._refuse("pipeline_receipt_before_enrolled_origin", event_id)
        key = (index, entity)
        if key not in self._open and len(self._open) >= self.max_windows:
            return self._refuse("open_window_capacity_exhausted", event_id)
        if entity not in self._entity_refs and len(self._entity_refs) >= self.max_entities:
            return self._refuse("active_entity_capacity_exhausted", event_id)
        if self._buffered >= self.max_events:
            return self._refuse("buffered_admission_capacity_exhausted", event_id)
        if record_type == "lineage_update" and any(record.get("payload", {}).get(k) is not None
                                                   for k in ("native_fact", "api_fact")):
            raise ValueError("context update cannot duplicate a native activity fact")
        if record_type == "activity" and record.get("payload", {}).get(fact_field) is None:
            raise ValueError("activity requires its actual native fact")
        other_fact = "api_fact" if fact_field == "native_fact" else "native_fact"
        if record.get("payload", {}).get(other_fact) is not None:
            raise ValueError("source family cannot inherit another family's evidence")
        if key not in self._open:
            self._open[key] = []
            self._entity_refs[entity] += 1
        envelope = {"admission": copy.deepcopy(record),
                    "admission_sha256": hashlib.sha256(_bytes(record)).hexdigest(),
                    "pipeline_observed_epoch": float(observed),
                    "pipeline_queue_delay_s": float(observed - admitted),
                    "unobserved_prior_stream_admissions": sequence - previous - 1}
        self._open[key].append(envelope)
        self._open_ids.add(source_event_key)
        self._buffered += 1
        self._sequences[stream] = sequence
        self._epoch_bindings[epoch_key] = stream
        return {"accepted": True, "event_id": event_id, "window_index": index,
                "scheduled_decision_epoch": float(self.origin + (index + 1) * self.width),
                "record_type": record_type}

    def advance(self, *, reference_epoch):
        now = _time(reference_epoch)
        if now < self._watermark or now < self._last_observed:
            raise ValueError("timer cannot go backwards or precede observed callbacks")
        ready = sorted((k for k in self._open if self.origin + (k[0] + 1) * self.width <= now))
        output = []
        for key in ready:
            index, entity = key
            end = self.origin + (index + 1) * self.width
            envelopes = sorted(self._open[key], key=lambda e:
                               (e["pipeline_observed_epoch"], e["admission"]["admission_stream_id"],
                                e["admission"]["admission_sequence"]))
            activity = [e for e in envelopes if e["admission"]["record_type"] == "activity"]
            updates = [e for e in envelopes if e["admission"]["record_type"] == "lineage_update"]
            identity = {"window_contract": KIND, "admission_mode": self.mode,
                        "run_id": self.run_id, "source_family": entity[0],
                        "session_source_epoch": dict(zip(("asset_id", "boot_id", "producer_id"), entity[1:4])),
                        "reference_clock_id": self.clock, "run_origin_epoch": float(self.origin),
                        "window_seconds": float(self.width), "window_index": index,
                        **dict(zip(("public_entity_id", "server_session_id", "target_scope_id"), entity[4:]))}
            ages = {}
            for item in activity:
                a = item["admission"]
                ages[a["event_id"]] = {
                    "point_s": float(end - _time(a["occurred_epoch"])),
                    "lower_s": float(max(Decimal(0), end - _time(a["occurred_interval_upper_epoch"]))),
                    "upper_s": float(max(Decimal(0), end - _time(a["occurred_interval_lower_epoch"])))}
            record = {"schema_version": 3, "kind": KIND if activity else CONTEXT_KIND,
                      "window_id": hashlib.sha256(_bytes(identity)).hexdigest(), **identity,
                      "window_start_epoch": float(end - self.width),
                      "scheduled_decision_epoch": float(end), "state_asof_epoch": float(end),
                      "emitted_at_epoch": float(now), "emission_lag_s": float(now - end),
                      "state_decision_requested": bool(activity),
                      "activity_count": len(activity), "context_update_count": len(updates),
                      "activity": activity, "context_updates": updates,
                      "activity_age_at_scheduled_decision_s": ages,
                      "observed_density_per_fixed_second": len(activity) / float(self.width),
                      "whole_behavior_coverage": "unobserved", "healthy_idle_proved": False,
                      "physical_agent_identity_proved": False,
                      "unobserved_prior_stream_admissions": sum(e["unobserved_prior_stream_admissions"] for e in envelopes)}
            raw = _bytes(record)
            output.append(CausalWindowV3(raw, hashlib.sha256(raw).hexdigest(), _WINDOW_TOKEN))
            del self._open[key]
            self._entity_refs[entity] -= 1
            if not self._entity_refs[entity]:del self._entity_refs[entity]
            self._buffered -= len(envelopes)
            for item in envelopes:
                a = item["admission"]
                epoch = a["source_epoch"]
                self._open_ids.remove((a["kind"], *(epoch[k] for k in
                                      ("asset_id", "boot_id", "producer_id")), a["event_id"]))
        self._watermark = now
        return tuple(output)

    def diagnostics(self):
        return {"open_windows": len(self._open), "active_entities": len(self._entity_refs),
                "buffered_admissions": self._buffered, "admission_streams": len(self._sequences),
                "bound_source_epochs": len(self._epoch_bindings), "admission_mode": self.mode,
                "reference_watermark_epoch": float(self._watermark),
                "refusals": dict(self._refusals), "healthy_idle_proved": False,
                "unfinished_windows_are_complete": False}
