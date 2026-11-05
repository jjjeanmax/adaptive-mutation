"""Conservative, typed interval-coverage admission for the r08 candidate.

The current native V2 producer emits bounded journal/audit *snapshots*, not a
continuous independent health stream. Replaying such a bundle admits positive
observations and their provenance, but cannot establish completeness of the
interval between two first receipts. Consequently this adapter only returns
``unobserved``. In particular an empty pinned journal is never ``healthy_idle``.

This deliberate limitation prevents a caller's status string, parser allowlist,
capture-end timestamp or successful SSH command from becoming a health proof.
A future continuous producer needs its own reviewed admission implementation;
no speculative producer fields or health booleans are accepted here.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import sys

from enterprise_context import NativeOutcomeHistory
from enterprise_inputs_r08 import AdmittedEnterpriseBatch, PROTOCOL_SHA256

_TOKEN = object()
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_SOURCE = Path(__file__).resolve().parent / "deployment" / "native-state-sensor-v2"
_MISSING_CONTINUITY = (
    "native_v2_snapshot_not_continuous_monitor",
    "journal_retention_loss_and_consumer_watermark_unattested",
    "end_to_end_delivery_watermark_unattested",
)


def _encoded(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError):
        raise ValueError("finite canonical coverage evidence required") from None


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _finite(value, field):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(field + " must be finite and nonnegative")
    return float(value)


def _integer(value, field, *, positive=False):
    if type(value) is not int or value < (1 if positive else 0):
        raise ValueError(field + " must be a bounded nonnegative integer")
    return value


def _binding(batch):
    if not isinstance(batch, AdmittedEnterpriseBatch):
        raise ValueError("protected-source AdmittedEnterpriseBatch required")
    # This revalidates both independently admitted assessment objects, as well
    # as the immutable original windows/profile, before using their binding.
    batch.normalized_records()
    return {
        "records_sha256": _sha(_encoded(batch.records)),
        "profile_sha256": _sha(_encoded(batch.profile)),
        "authorization_snapshot_sha256": batch.authorization.snapshot_sha256,
        "native_snapshot_sha256": None if batch.native is None else batch.native.snapshot_hash,
    }


def _loader():
    """Load only the existing fixed versioned replay code, never a bundle path."""
    if str(_SOURCE) not in sys.path:
        sys.path.insert(0, str(_SOURCE))
    for name in ("native_v2_contract", "native_v2_context"):
        loaded = sys.modules.get(name)
        if loaded is not None and Path(loaded.__file__).resolve() != _SOURCE / (name + ".py"):
            raise ValueError("versioned native coverage replay import was shadowed")
    spec = importlib.util.spec_from_file_location(
        "coverage_r08_native_v2_prepare", _SOURCE / "prepare_windows.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _snapshot_summary(loader, root, descriptor, inventory, profile):
    # The old loader independently replays all the native/kernel/authentication
    # proofs. Re-read with the same reserved pins before deriving diagnostics;
    # bytes changed after that replay cannot become accepted monitor evidence.
    raw = {name: loader.read(root, path, inventory[path])
           for name, path in descriptor["raw_files"].items()}
    clock_raw = loader.read(root, descriptor["clock_file"], inventory[descriptor["clock_file"]])
    receipt_raw = loader.read(root, descriptor["receipt_file"], inventory[descriptor["receipt_file"]])
    manifest = loader.strict_json(raw["capture.json"])
    clock = loader.strict_json(clock_raw)
    receipt = loader.strict_json(receipt_raw)
    asset = manifest["asset_id"]
    sensors = profile["native_outcome_evidence"]["sensors"]
    enrolled = {name: value for name, value in sensors.items() if value["asset_id"] == asset}
    if not enrolled or any(manifest["native_unit"] not in value["execution_units"]
                           for value in enrolled.values()):
        raise ValueError("capture scope must bind enrolled monitor sensors and execution unit")

    start = _finite(manifest["native_start_epoch"], "native capture start")
    end = _finite(manifest["native_end_epoch"], "native capture end")
    start_mono = _integer(manifest["native_start_monotonic_ns"], "capture start monotonic", positive=True)
    end_mono = _integer(manifest["native_end_monotonic_ns"], "capture end monotonic", positive=True)
    duration = end - start
    if not 0 < duration <= 120 or end_mono <= start_mono:
        raise ValueError("native capture clock reset or invalid duration")
    if abs(duration - (end_mono - start_mono) / 1e9) > .05:
        raise ValueError("native capture wall/monotonic clock discontinuity")
    for field in ("audit_device", "audit_inode", "audit_start_offset", "audit_end_offset"):
        _integer(manifest[field], field, positive=field in {"audit_device", "audit_inode"})
    if manifest["audit_end_offset"] - manifest["audit_start_offset"] != len(raw["audit.log"]):
        raise ValueError("audit offset reset/truncation or unmatched slice")
    before, after = manifest["audit_initial_status"], manifest["audit_final_status"]
    for status in (before, after):
        if any(status.get(key) != expected for key, expected in
               (("enabled", "1"), ("lost", "0"), ("backlog", "0"))):
            raise ValueError("audit loss/backlog or disabled source")
    pid_before, pid_after = before.get("pid"), after.get("pid")
    pid_missing = pid_before is None or pid_after is None
    if not pid_missing:
        if (not isinstance(pid_before, str) or not re.fullmatch(r"[1-9][0-9]*", pid_before)
                or not isinstance(pid_after, str) or not re.fullmatch(r"[1-9][0-9]*", pid_after)
                or pid_before != pid_after):
            raise ValueError("audit daemon reset or invalid PID evidence")

    # Recompute bounds from the same existing measured clock contract. The
    # intersection is uncertainty, not license to expand observation coverage.
    lower, upper = -math.inf, math.inf
    for sample in clock["samples"]:
        lower = max(lower, sample["reference_before_epoch"] - sample["native_epoch"])
        upper = min(upper, sample["reference_after_epoch"] - sample["native_epoch"])
    if not math.isfinite(lower) or not math.isfinite(upper) or lower > upper:
        raise ValueError("inconsistent measured clock bounds")
    inner_start, inner_end = start + upper, end + lower
    inner = ([inner_start, inner_end] if inner_start <= inner_end else None)
    received = _finite(receipt["reference_received_epoch"], "actual first complete receipt")
    if end + upper > received:
        raise ValueError("capture clock uncertainty extends after its complete receipt")

    return {
        "asset_id": asset,
        "collector_id": profile["native_outcome_evidence"]["collector_id"],
        "enrolled_sensors": enrolled,
        "native_unit": manifest["native_unit"],
        "boot_id": manifest["boot_id"],
        "capture_manifest_sha256": _sha(raw["capture.json"]),
        "native_enrollment_sha256": _sha(raw["native-enrollment.json"]),
        "context_enrollment_sha256": _sha(raw["context-enrollment.json"]),
        "clock_sha256": _sha(clock_raw), "receipt_sha256": _sha(receipt_raw),
        "journal_sha256": _sha(raw["journal.jsonl"]), "audit_sha256": _sha(raw["audit.log"]),
        "raw_native_interval_epoch": [start, end],
        "measured_clock_offset_bounds_s": [lower, upper],
        "conservative_snapshot_interval_epoch": inner,
        "actual_first_complete_receipt_epoch": received,
        "audit_slice": {key: manifest[key] for key in
                        ("audit_device", "audit_inode", "audit_start_offset", "audit_end_offset")},
        "audit_initial_status": before, "audit_final_status": after,
        "audit_daemon_pid_evidence_missing": pid_missing,
        "journal_bytes": len(raw["journal.jsonl"]), "audit_bytes": len(raw["audit.log"]),
        "continuity_attested": False,
        "transport_attestation_in_prepared_bundle": False,
        "monitor_identity_basis": "operator_enrolled_profile_and_pinned_native_source_artifacts",
    }


class AdmittedCoverage:
    """Immutable snapshot evidence bound to exact protected events/profile.

    This type does not certify continuous health. ``statuses_for`` deliberately
    refuses to turn positive facts or empty files into interval completeness.
    """
    __slots__ = ("_evidence", "_binding", "_sha256")

    def __init__(self, evidence, binding, *, _token=None):
        if _token is not _TOKEN:
            raise ValueError("use pinned native coverage admission")
        object.__setattr__(self, "_evidence", _encoded(evidence))
        object.__setattr__(self, "_binding", _encoded(binding))
        object.__setattr__(self, "_sha256", _sha(self._evidence))

    def __setattr__(self, name, value):
        raise AttributeError("admitted coverage is immutable")

    @property
    def snapshot_sha256(self):
        return self._sha256

    @property
    def evidence(self):
        return json.loads(self._evidence)

    def _rows_and_times(self, batch, decision_times):
        if _encoded(_binding(batch)) != self._binding:
            raise ValueError("coverage does not bind these exact protected events and profile")
        rows = batch.normalized_records()
        times = ([NativeOutcomeHistory.received_cutoff(row) for row in rows]
                 if decision_times is None else list(decision_times))
        if len(times) != len(rows):
            raise ValueError("one coverage decision time per admitted window required")
        times = [_finite(value, "coverage decision time") for value in times]
        if any(value < NativeOutcomeHistory.received_cutoff(row) for row, value in zip(rows, times)):
            raise ValueError("coverage decision cannot precede actual first receipt")
        return rows, times

    def statuses_for(self, batch, decision_times=None):
        """Return interval statuses; native V2 cannot prove a complete interval."""
        rows, _ = self._rows_and_times(batch, decision_times)
        return ["unobserved"] * len(rows)

    def diagnostics_for(self, batch, decision_times=None):
        rows, times = self._rows_and_times(batch, decision_times)
        evidence = self.evidence
        sources = {item["capture_manifest_sha256"]: item for item in evidence["sources"]}
        associations = evidence["event_capture_manifest_sha256"]
        result, previous = [None] * len(rows), {}
        for i in sorted(range(len(rows)), key=lambda index:
                        (rows[index]["run_start_epoch"], times[index],
                         rows[index]["family_id"], rows[index]["window_index"])):
            row, decision = rows[i], times[i]
            key = (row["run_start_epoch"], row["family_id"])
            start = previous.get(key, 0.)
            previous[key] = decision
            epoch_interval = [row["run_start_epoch"] + start, row["run_start_epoch"] + decision]
            applicable = [sources[pin] for pin in sorted({associations[event["event_id"]]
                                                         for event in row["events"]})]
            inside = bool(applicable) and all(
                source["conservative_snapshot_interval_epoch"] is not None
                and source["conservative_snapshot_interval_epoch"][0] <= epoch_interval[0]
                and epoch_interval[1] <= source["conservative_snapshot_interval_epoch"][1]
                for source in applicable)
            reasons = list(_MISSING_CONTINUITY)
            if not inside:
                reasons.append("requested_receipt_interval_extends_beyond_capture_snapshot")
            if any(source["audit_daemon_pid_evidence_missing"] for source in applicable):
                reasons.append("audit_daemon_pid_evidence_missing")
            result[i] = {
                "coverage": "unobserved", "interval_complete": False,
                "reason_codes": reasons, "producer_contract_status": "insufficient_for_interval_health",
                "family_id": row["family_id"], "window_index": row["window_index"],
                "requested_receipt_interval_epoch": epoch_interval,
                "decision_time_s": decision,
                "observed_event_count": len(row["events"]),
                "observed_sources": sorted({event["source"] for event in row["events"]}),
                "positive_event_presence_is_interval_completeness": False,
                "source_capture_manifest_sha256": [source["capture_manifest_sha256"] for source in applicable],
                "requested_interval_inside_each_snapshot": inside,
                "coverage_snapshot_sha256": self.snapshot_sha256,
            }
        return result


def admit_native_v2_coverage(batch, *, prepared_root, manifest_sha256):
    """Replay an independently pinned V2 bundle and bind snapshot diagnostics.

    The supplied SHA must be independently reserved by the operator, just as
    for the existing source loader. A self-computed SHA is integrity checking,
    not authentication of an arbitrary purported monitor. This API never
    upgrades the producer's missing continuity evidence to a positive status.
    """
    binding = _binding(batch)
    if not isinstance(manifest_sha256, str) or not _SHA.fullmatch(manifest_sha256):
        raise ValueError("independently pinned prepared manifest SHA256 required")
    root = Path(prepared_root)
    if not root.is_absolute():
        raise ValueError("absolute pinned prepared source directory required")
    loader = _loader()
    rows, profile, native, manifest, authorization = loader.load_prepared(root, manifest_sha256)
    replay_binding = {
        "records_sha256": _sha(_encoded(rows)), "profile_sha256": _sha(_encoded(profile)),
        "authorization_snapshot_sha256": authorization.snapshot_sha256,
        "native_snapshot_sha256": native.snapshot_hash,
    }
    if binding != replay_binding:
        raise ValueError("monitor evidence does not bind these exact protected events and profile")
    inventory = manifest["files_sha256"]
    sources = [_snapshot_summary(loader, root, descriptor, inventory, profile)
               for descriptor in manifest["sources"]]
    by_pin = {item["capture_manifest_sha256"]: item for item in sources}
    if len(by_pin) != len(sources):
        raise ValueError("repeated monitor snapshot cannot attest independent coverage")
    associations = {}
    provenance = authorization.provenance["events"]
    for row in rows:
        for event in row["events"]:
            fact = native.by_event[event["event_id"]]
            pin = provenance[event["event_id"]]["target_raw_manifest_sha256"]
            source = by_pin.get(pin)
            if (source is None or source["asset_id"] != fact["asset_id"]
                    or fact["sensor_id"] not in source["enrolled_sensors"]
                    or source["enrolled_sensors"][fact["sensor_id"]]["source"] != event["source"]
                    or source["actual_first_complete_receipt_epoch"] != row["run_start_epoch"] + event["received_s"]):
                raise ValueError("event lacks exact enrolled monitor/first-receipt association")
            associations[event["event_id"]] = pin
    evidence = {
        "schema_version": 1, "kind": "r08_admitted_native_v2_snapshot_coverage",
        "protocol_sha256": PROTOCOL_SHA256, "prepared_manifest_sha256": manifest_sha256,
        "batch_binding": binding, "sources": sources,
        "event_capture_manifest_sha256": associations,
        "positive_interval_health_supported": False,
        "producer_contract_status": "insufficient_for_interval_health",
        "missing_continuity_evidence": list(_MISSING_CONTINUITY),
    }
    return AdmittedCoverage(evidence, binding, _token=_TOKEN)
