"""Pinned, counterfactual OFFLINE replay of separately protected V3 sources.

No SSH, network, keys, service activation, private oracle, training, calibration
or state labels are used. Original measured source times remain untouched.
Admission/pipeline/timer times come from an explicit logical replay schedule;
they are NOT measured live inference or end-to-end latency. Actual execution
wall/monotonic times are reported separately, outside the experiment clock.
"""
from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import importlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import sys
import time

import api_capture_admission_v3 as api
from causal_windows_v3 import CausalAdmissionWindowsV3
from causal_features_v3 import CausalFeatureProjectorV3

KIND = "counterfactual_development_replay_result_v3"
RESERVATION_KIND = "reserved_development_replay_v3"
MODE = "counterfactual_offline_replay"
_TOKEN = object()
_MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
MAX_INPUT_BYTES = 256*1024*1024
MAX_BLOB_BYTES = 128*1024*1024
MAX_RESULT_BYTES = 128*1024*1024
MAX_RECORDS = 50000
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class ReplayError(ValueError):
    def __init__(self, reason):self.reason = reason;super().__init__(reason)


def need(value, reason):
    if not value:raise ReplayError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def sha(raw):return hashlib.sha256(raw).hexdigest()


def strict(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            need(key not in value, "duplicate_reservation_member");value[key] = item
        return value
    def invalid(_):raise ReplayError("nonfinite_reservation_number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def closed(value, fields):
    need(isinstance(value, dict) and set(value) == set(fields), "closed_replay_schema_required")


def epoch(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0, "finite_replay_epoch_required")
    return float(value)


def token(value):
    need(isinstance(value, str) and 0 < len(value) <= 4096 and all(ord(c) >= 32 for c in value), "bounded_public_replay_identifier_required")
    return value


def pin(value):
    need(isinstance(value, str) and _SHA.fullmatch(value), "explicit_replay_sha256_required")
    return value


def blob_name(value):
    token(value);path = PurePosixPath(value)
    need(len(value) <= 512 and not path.is_absolute() and path.as_posix() == value and ".." not in path.parts
         and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", value), "relative_reserved_blob_name_required")
    return value


def _native():
    directory = Path(__file__).resolve().parents[1] / "native-state-sensor-v3"
    if str(directory) not in sys.path:sys.path.insert(0, str(directory))
    module = importlib.import_module("evidence_v3")
    need(Path(module.__file__).resolve() == (directory/"evidence_v3.py").resolve(), "native_provider_import_shadowed")
    return module


def _identity(value):
    closed(value, {"source_family", "session_source_epoch", "public_entity_id", "server_session_id", "target_scope_id"})
    source = value["session_source_epoch"]
    closed(source, {"asset_id", "boot_id", "producer_id"})
    return (token(value["source_family"]), *(token(source[k]) for k in ("asset_id", "boot_id", "producer_id")),
            *(token(value[k]) for k in ("public_entity_id", "server_session_id", "target_scope_id")))


def _from_admission(record, family):
    return {"source_family":family, "session_source_epoch":record["source_epoch"],
        **{k:record[k] for k in ("public_entity_id", "server_session_id", "target_scope_id")}}


def _from_window(record):
    return {k:record[k] for k in ("source_family", "session_source_epoch", "public_entity_id", "server_session_id", "target_scope_id")}


def _interval(value):
    if value is None:return
    need(isinstance(value, list) and len(value) == 2 and epoch(value[0]) <= epoch(value[1]), "public_session_interval_required")


def _reservation(raw, expected):
    need(isinstance(raw, bytes) and 0 < len(raw) <= 4*1024*1024 and sha(raw) == pin(expected), "external_reservation_raw_pin_mismatch")
    value = strict(raw)
    closed(value, {"schema_version", "kind", "mode", "run", "tick_count", "roster", "sources", "blobs", "schedule"})
    need(type(value["schema_version"]) is int and value["schema_version"] == 3 and value["kind"] == RESERVATION_KIND
         and value["mode"] == MODE, "explicit_counterfactual_replay_reservation_required")
    run = value["run"];closed(run, {"run_id", "reference_clock_id", "run_origin_epoch", "window_seconds"})
    token(run["run_id"]);token(run["reference_clock_id"]);origin = epoch(run["run_origin_epoch"])
    width = epoch(run["window_seconds"]);need(width in {.2, 1., 2.}, "fixed_replay_window_width_required")
    n = value["tick_count"]
    need(type(n) is int and 1 <= n <= 2048 and isinstance(value["roster"], list)
         and len(value["roster"]) <= 2048 and n*len(value["roster"]) <= 65536, "bounded_registered_tick_roster_required")
    need(isinstance(value["blobs"], dict) and 1 <= len(value["blobs"]) <= 8192, "bounded_reserved_blob_inventory_required")
    for name, digest in value["blobs"].items():blob_name(name);pin(digest)
    need(isinstance(value["sources"], list) and 1 <= len(value["sources"]) <= 4, "bounded_explicit_sources_required")
    sources, checkpoints, used, profile_contracts = {}, set(), set(), set()
    for source in value["sources"]:
        closed(source, {"source_id", "family", "profile_blob", "profile_raw_sha256", "profile_canonical_sha256", "checkpoints"})
        sid = token(source["source_id"])
        need(sid not in sources and source["family"] in {"api", "native_delegated"}, "unique_explicit_source_contract_required")
        sources[sid] = source;used.add(blob_name(source["profile_blob"]))
        pin(source["profile_raw_sha256"]);pin(source["profile_canonical_sha256"])
        contract = (source["family"],source["profile_canonical_sha256"])
        need(contract not in profile_contracts, "duplicate_source_profile_alias");profile_contracts.add(contract)
        need(isinstance(source["checkpoints"], list) and 1 <= len(source["checkpoints"]) <= 256, "bounded_source_checkpoints_required")
        for checkpoint in source["checkpoints"]:
            closed(checkpoint, {"checkpoint_id", "series_files", "clock_pairs", "input_inventory_sha256"})
            key = (sid, token(checkpoint["checkpoint_id"]))
            need(key not in checkpoints, "repeated_source_checkpoint");checkpoints.add(key)
            pin(checkpoint["input_inventory_sha256"])
            need(isinstance(checkpoint["series_files"], dict) and checkpoint["series_files"], "complete_provider_series_inventory_required")
            for name, blob in checkpoint["series_files"].items():blob_name(name);used.add(blob_name(blob))
            pairs = checkpoint["clock_pairs"]
            need(isinstance(pairs, list) and len(pairs) <= 150, "explicit_clock_capsule_receipt_pairs_required")
            for pair in pairs:
                closed(pair, {"asset_id", "clock_blob", "receipt_blob"});token(pair["asset_id"])
                need(pair["asset_id"] == "INTERNAL" if source["family"] == "api" else pair["asset_id"] in {"DMZ", "INTERNAL"}, "physical_clock_asset_required")
                used.update((blob_name(pair["clock_blob"]), blob_name(pair["receipt_blob"])))
    need(used == set(value["blobs"]), "reserved_blob_inventory_missing_or_unreferenced")
    roster_ids, identities = set(), set()
    horizon = float(Decimal(str(origin)) + n*Decimal(str(width)))
    for item in value["roster"]:
        closed(item, {"roster_id", "source_id", "identity", "observation_start_epoch", "observation_end_epoch", "session_open_interval_epoch", "session_end_interval_epoch"})
        rid, sid = token(item["roster_id"]), token(item["source_id"])
        need(rid not in roster_ids and sid in sources, "unique_registered_roster_source_required");roster_ids.add(rid)
        identity = _identity(item["identity"])
        need(identity[0] == sources[sid]["family"] and identity not in identities, "unique_source_scoped_roster_identity_required")
        identities.add(identity)
        need(origin <= epoch(item["observation_start_epoch"]) < epoch(item["observation_end_epoch"]) <= horizon,
             "bounded_registered_observation_horizon_required")
        _interval(item["session_open_interval_epoch"]);_interval(item["session_end_interval_epoch"])
        opened, ended = item["session_open_interval_epoch"], item["session_end_interval_epoch"]
        need(opened is None or ended is None or opened[0] <= ended[1], "public_session_lifetime_brackets_impossible")
    need(isinstance(value["schedule"], list) and 1 <= len(value["schedule"]) <= 8192, "bounded_explicit_callback_schedule_required")
    called, ticks, last = set(), [], origin
    for step in value["schedule"]:
        need(isinstance(step, dict), "explicit_replay_step_required")
        if step.get("kind") == "source_callback":
            closed(step, {"kind", "source_id", "checkpoint_id", "admitted_at_epoch", "pipeline_observed_epoch"})
            key = (token(step["source_id"]), token(step["checkpoint_id"]))
            need(key in checkpoints and key not in called, "every_checkpoint_requires_one_callback");called.add(key)
            now = epoch(step["pipeline_observed_epoch"])
            need(origin <= epoch(step["admitted_at_epoch"]) <= now < horizon, "counterfactual_callback_outside_registered_horizon")
        elif step.get("kind") == "tick":
            closed(step, {"kind", "tick_index", "emitted_at_epoch"})
            index = step["tick_index"]
            need(type(index) is int and index == len(ticks) and index < n, "every_registered_tick_requires_ordered_callback")
            now = epoch(step["emitted_at_epoch"])
            scheduled = float(Decimal(str(origin)) + (index+1)*Decimal(str(width)))
            need(scheduled <= now, "replay_timer_cannot_precede_registered_tick");ticks.append(index)
        else:raise ReplayError("unknown_replay_step")
        need(now >= last, "counterfactual_callback_clock_regression");last = now
    need(called == checkpoints and ticks == list(range(n)) and value["schedule"][-1]["kind"] == "tick",
         "complete_checkpoint_and_registered_tick_schedule_required")
    return value


def _error(exc):
    reason = getattr(exc, "reason", None)
    return {"error_type":type(exc).__name__, "reason":reason if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,127}", reason)
            else "provider_or_projection_refused", "message_sha256":sha(str(exc).encode("utf-8"))}


def _input_inventory(files, pairs, family):
    inventory = {name:sha(raw) for name,raw in files.items()};counts = {}
    for ordinal, (asset,clock,receipt) in enumerate(pairs):
        if family == "api":
            names = (("clock.json", "clock-receipt.json") if ordinal == 0 else
                     ("clock-extra-%04d.json"%ordinal, "clock-receipt-extra-%04d.json"%ordinal))
        else:
            index = counts.get(asset, 0);counts[asset] = index+1
            names = (f"clock-{asset}-{index:03}.json", f"clock-receipt-{asset}-{index:03}.json")
        need(not set(names)&set(inventory), "reserved_clock_inventory_alias_collision")
        inventory.update({name:sha(raw) for name,raw in zip(names,(clock,receipt))})
    return sha(canonical(inventory))


class DevelopmentReplayV3:
    """Sealed report plus original runtime capabilities, never JSON re-admission."""
    __slots__ = ("_raw", "_digest", "_authority", "_admissions", "_windows", "_features")

    def __init__(self, record, admissions, windows, features, *, _authority=None):
        need(_authority is _TOKEN, "protected_replay_factory_required")
        raw = canonical(record);need(len(raw) <= MAX_RESULT_BYTES, "bounded_replay_result_required")
        for name, value in (("_raw",raw), ("_digest",sha(raw)), ("_authority",_TOKEN), ("_admissions",tuple(admissions)),
                            ("_windows",tuple(windows)), ("_features",tuple(features))):object.__setattr__(self, name, value)

    def __setattr__(self, name, value):raise AttributeError("sealed development replay is immutable")

    def authorized_record(self):
        need(self._authority is _TOKEN and sha(self._raw) == self._digest and sha(Path(__file__).read_bytes()) == _MODULE_SHA,
             "sealed_replay_or_implementation_changed")
        return json.loads(self._raw)

    def admissions(self):self.authorized_record();return self._admissions
    def windows(self):self.authorized_record();return self._windows
    def feature_proposals(self):self.authorized_record();return self._features


def replay_reserved(reservation_raw, blobs, *, expected_reservation_raw_sha256):
    replay_started_wall, replay_started_mono = time.time_ns(), time.monotonic_ns()
    reservation = _reservation(reservation_raw, expected_reservation_raw_sha256)
    need(isinstance(blobs, dict) and set(blobs) <= set(reservation["blobs"]) and
         all(isinstance(raw, bytes) and len(raw) <= MAX_BLOB_BYTES for raw in blobs.values()) and
         sum(map(len, blobs.values())) <= MAX_INPUT_BYTES, "bounded_reserved_input_bytes_required")
    input_status = [{"blob":name, "expected_raw_sha256":digest, "actual_raw_sha256":None if name not in blobs else sha(blobs[name]),
                     "status":"missing" if name not in blobs else "verified" if sha(blobs[name]) == digest else "pin_mismatch"}
                    for name,digest in sorted(reservation["blobs"].items())]
    invalid = {item["blob"] for item in input_status if item["status"] != "verified"}
    def get(name):need(name not in invalid, "reserved_input_blob_missing_or_pin_mismatch");return blobs[name]
    run = reservation["run"]
    scheduler = CausalAdmissionWindowsV3(**run)
    projector = CausalFeatureProjectorV3(window_seconds=run["window_seconds"])
    sources, callbacks, refusals, execution = {}, [], [], []
    admitted, produced_windows, proposed = [], [], []
    observed_sessions, feature_errors, seen_admissions = {}, {}, set()
    for descriptor in reservation["sources"]:
        sid = descriptor["source_id"];state = {"descriptor":descriptor, "observer":None, "enrollment":None, "disabled":False}
        sources[sid] = state
        try:
            raw = get(descriptor["profile_blob"])
            need(sha(raw) == descriptor["profile_raw_sha256"], "reserved_profile_raw_pin_mismatch")
            profile = strict(raw)
            provider = api if descriptor["family"] == "api" else _native()
            state["provider"] = provider
            enrollment = provider.verify_enrollment(profile, expected_profile_sha256=descriptor["profile_canonical_sha256"])
            config = profile["api_capture_admission_v3" if descriptor["family"] == "api" else "native_delegated_admission_v3"]
            need(all(config[k] == run[k] for k in ("run_id", "reference_clock_id", "run_origin_epoch")), "reserved_source_run_or_clock_differs")
            state.update(provider=provider, enrollment=enrollment,
                observer=(provider.APIAsOfAdmissionV3(enrollment) if descriptor["family"] == "api" else provider.NativeV3AsOfAdmission(enrollment)))
        except Exception as exc:
            state["disabled"] = True
            refusals.append({"stage":"source_initialization", "source_id":sid, **_error(exc)})
    for ordinal, step in enumerate(reservation["schedule"]):
        started_wall, started_mono = time.time_ns(), time.monotonic_ns()
        if step["kind"] == "source_callback":
            sid = step["source_id"];state = sources[sid];descriptor = state["descriptor"]
            checkpoint = next(c for c in descriptor["checkpoints"] if c["checkpoint_id"] == step["checkpoint_id"])
            item = {"step_index":ordinal, **step, "pending":[], "admitted_count":0, "input_inventory_sha256":checkpoint["input_inventory_sha256"]}
            callbacks.append(item)
            try:
                need(not state["disabled"], "source_quarantined_after_refusal")
                files = {name:get(blob) for name,blob in checkpoint["series_files"].items()}
                pairs = [(pair["asset_id"],get(pair["clock_blob"]),get(pair["receipt_blob"])) for pair in checkpoint["clock_pairs"]]
                need(_input_inventory(files, pairs, descriptor["family"]) == checkpoint["input_inventory_sha256"],
                     "reserved_checkpoint_input_inventory_pin_mismatch")
                # Unused future clock/raw capsules may not influence an earlier
                # logical replay callback either. This is a cutoff, not retiming.
                receipts = [strict(raw) for name,raw in files.items() if re.fullmatch(r"receipt-[0-9]{5}\.json", name)]
                receipts += [strict(pair[2]) for pair in pairs]
                need(receipts and all(epoch(receipt["reference_received_epoch"]) <= step["admitted_at_epoch"] for receipt in receipts),
                     "future_acquisition_in_counterfactual_callback")
                if descriptor["family"] == "api" and not pairs:
                    raise ReplayError("no_acquired_covering_api_clock_capsule")
                if descriptor["family"] == "api":
                    primary, extra = pairs[0], [pair[1:] for pair in pairs[1:]]
                    batch = api.verify_api_capture_series_v3(files, *primary[1:], state["enrollment"],
                        expected_input_inventory_sha256=checkpoint["input_inventory_sha256"], additional_clock_pairs=extra)
                else:
                    grouped = {}
                    for asset,clock,receipt in pairs:grouped.setdefault(asset, []).append((clock,receipt))
                    batch = state["provider"].verify_native_series_v3(files, grouped, state["enrollment"],
                        expected_input_inventory_sha256=checkpoint["input_inventory_sha256"])
                verified = batch.authorized_record()
                item.update(status="verified", pending=verified.get("pending", []),
                    all_record_count=verified.get("all_record_count"), sessionless_record_count=verified.get("sessionless_record_count", 0),
                    complete_epoch=verified["complete_epoch"], count_semantics="complete source prefix; admitted_count is incremental",
                    acquisition_count=len(strict(files["acquisition-series.json"])["entries"]))
                item["candidate_proof_status"] = "pending_candidates" if item["pending"] else "selected_prerequisites_supported"
                candidate_ids = {event["event_id"] if "event_id" in event else event["fact"]["event_id"] for event in verified["events"]}
                need(len(admitted)+sum((sid,event_id) not in seen_admissions for event_id in candidate_ids) <= MAX_RECORDS and len(item["pending"]) <= MAX_RECORDS,
                     "bounded_development_replay_inventory_required")
                events = state["observer"].ingest(batch, admitted_at_epoch=step["admitted_at_epoch"])
                item["admitted_count"] = len(events)
                admitted.extend(events)
                for event in events:
                    record = event.authorized_record();seen_admissions.add((sid,record["event_id"]))
                    identity = _from_admission(record, descriptor["family"])
                    observed_sessions[(sid,_identity(identity))] = identity
                    try:
                        outcome = scheduler.ingest(event, pipeline_observed_epoch=step["pipeline_observed_epoch"])
                        if not outcome["accepted"]:refusals.append({"stage":"scheduler_admission", "source_id":sid, "step_index":ordinal, **outcome})
                    except Exception as exc:
                        refusals.append({"stage":"scheduler_boundary", "source_id":sid, "step_index":ordinal,
                            "event_id":record["event_id"], **_error(exc)})
            except Exception as exc:
                pending_clock = descriptor["family"] == "api" and getattr(exc, "reason", None) in {
                    "no_acquired_covering_api_clock_capsule", "api_prefix_lacks_acquired_covering_clock_capsule"}
                item["status"] = "pending" if pending_clock else "refused";item["error"] = _error(exc)
                item["candidate_proof_status"] = "pending_candidates" if pending_clock else "unavailable_after_refusal"
                if pending_clock:
                    item["pending"] = [{"reason":exc.reason, "subject_identity_verified":False}]
                else:
                    state["disabled"] = True
                    refusals.append({"stage":"source_callback", "source_id":sid, "checkpoint_id":step["checkpoint_id"], "step_index":ordinal, **_error(exc)})
        else:
            for window in scheduler.advance(reference_epoch=step["emitted_at_epoch"]):
                produced_windows.append(window)
                try:
                    proposal = projector.project(window)
                    if proposal is not None:proposed.append(proposal)
                except Exception as exc:
                    record = window.as_record();feature_errors[record["window_id"]] = _error(exc)
                    refusals.append({"stage":"feature_projection", "window_id":record["window_id"], "step_index":ordinal, **_error(exc)})
        finished_mono, finished_wall = time.monotonic_ns(), time.time_ns()
        execution.append({"step_index":ordinal, "host_started_wall_ns":started_wall, "host_finished_wall_ns":finished_wall,
            "host_started_monotonic_ns":started_mono, "host_finished_monotonic_ns":finished_mono,
            "processing_elapsed_ns":finished_mono-started_mono, "mapped_to_experiment_reference_clock":False})
    window_records = [window.as_record() for window in produced_windows]
    registered, registered_keys = [], {(item["source_id"],_identity(item["identity"])) for item in reservation["roster"]}
    origin, width = Decimal(str(run["run_origin_epoch"])), Decimal(str(run["window_seconds"]))
    tick_steps = [step for step in reservation["schedule"] if step["kind"] == "tick"]
    for index in range(reservation["tick_count"]):
        start, end = float(origin+index*width), float(origin+(index+1)*width)
        rows = [row for row in window_records if row["window_index"] == index];opportunities = []
        for roster in reservation["roster"]:
            source_callbacks = [item for item in callbacks if item["source_id"] == roster["source_id"] and item["pipeline_observed_epoch"] < end]
            latest = source_callbacks[-1] if source_callbacks else None
            matched = [row for row in rows if _identity(_from_window(row)) == _identity(roster["identity"])]
            overlap = start < roster["observation_end_epoch"] and end > roster["observation_start_epoch"]
            eligible = roster["observation_start_epoch"] <= end < roster["observation_end_epoch"]
            status = "outside_registered_observation_horizon" if not eligible else "activity" if any(row["activity_count"] for row in matched) else "context_only" if matched else "no_window"
            opportunities.append({"roster_id":roster["roster_id"], "source_id":roster["source_id"], "status":status,
                "decision_within_observation_horizon":eligible, "window_overlaps_observation_horizon":overlap,
                "window_ids":[row["window_id"] for row in matched], "feature_refused_window_ids":[row["window_id"] for row in matched if row["window_id"] in feature_errors],
                "feature_status":"refused" if any(row["window_id"] in feature_errors for row in matched) else
                    "proposal_available" if any(row["activity_count"] for row in matched) else "not_requested",
                "estimator_status":"not_fitted",
                "source_status_at_scheduled_cutoff":"missing" if latest is None else latest["status"],
                "source_pending_at_scheduled_cutoff":None if latest is None or latest["status"] not in {"verified", "pending"} else len(latest["pending"]),
                "pending_is_not_attributed_to_this_session":True, "no_window_is_benign_or_idle":False,
                "observation_horizon_is_session_close":False})
        registered.append({"tick_index":index, "scheduled_decision_epoch":end,
            "registered_counterfactual_timer_epoch":tick_steps[index]["emitted_at_epoch"],
            "window_ids":[row["window_id"] for row in rows], "window_emission_epochs":[row["emitted_at_epoch"] for row in rows],
            "roster_opportunities":opportunities, "attack_state_estimated":False})
    logical = {"schema_version":3, "kind":KIND, "mode":MODE, "run":run,
        "reservation_raw_sha256":expected_reservation_raw_sha256, "runner_module_sha256":_MODULE_SHA,
        "implementation_sha256":{"runner":_MODULE_SHA,
            "scheduler":sha(Path(sys.modules[CausalAdmissionWindowsV3.__module__].__file__).read_bytes()),
            "features":sha(Path(sys.modules[CausalFeatureProjectorV3.__module__].__file__).read_bytes()),
            "providers":{sid:sha(Path(state["provider"].__file__).read_bytes()) for sid,state in sources.items() if "provider" in state}},
        "reservation":reservation,
        "input_status":input_status, "registered_public_roster":reservation["roster"], "callbacks":callbacks,
        "roster_identity_scope":"common run/reference clock/origin plus full family/asset/boot/producer/entity/SID/scope identity; not all attempted client episodes",
        "admissions":[event.authorized_record() for event in admitted], "windows":window_records,
        "feature_proposals":[feature.authorized_record() for feature in proposed], "registered_ticks":registered,
        "refusals":refusals, "unregistered_observed_sessions":[{"source_id":sid, "identity":identity}
            for (sid,key),identity in sorted(observed_sessions.items()) if (sid,key) not in registered_keys],
        "scheduler_diagnostics":scheduler.diagnostics(), "feature_diagnostics":projector.diagnostics(),
        "accounting":{"registered_ticks":reservation["tick_count"], "executed_tick_callbacks":len(tick_steps),
            "scheduled_source_callbacks":len(callbacks), "admitted_observations_and_contexts":len(admitted),
            "source_refused_callbacks":sum(item["status"] == "refused" for item in callbacks),
            "source_pending_callbacks":sum(item["status"] == "pending" or bool(item["pending"]) for item in callbacks),
            "whole_behavior_coverage":"unobserved", "private_oracle_loaded":False, "healthy_idle_proved":False},
        "interpretation":{"source_timestamps":"original measured source receipts/proof times; source TCB verification is prerequisite",
            "schedule_timestamps":"explicit counterfactual logical replay; not measured inference or decision latency",
            "processing_timestamps":"separate host clocks, not synchronized by this runner to the experiment reference clock",
            "model_fitted":False, "calibrated":False, "state_or_intent_labels_assigned":False}}
    finished_mono, finished_wall = time.monotonic_ns(), time.time_ns()
    return DevelopmentReplayV3({"schema_version":3, "kind":KIND, "logical_result":logical,
        "logical_result_sha256":sha(canonical(logical)), "execution_trace":execution,
        "execution_total":{"host_started_wall_ns":replay_started_wall, "host_finished_wall_ns":finished_wall,
            "host_started_monotonic_ns":replay_started_mono, "host_finished_monotonic_ns":finished_mono,
            "processing_elapsed_ns":finished_mono-replay_started_mono, "mapped_to_experiment_reference_clock":False,
            "scope":"validation and replay; final report serialization/export excluded"}},
        admitted, produced_windows, proposed, _authority=_TOKEN)


def read_reserved_blobs(root, reservation):
    root = Path(root).resolve(strict=True);need(root.is_dir(), "reserved_input_directory_required")
    result = {}
    for name in reservation["blobs"]:
        path = root.joinpath(*PurePosixPath(blob_name(name)).parts)
        cursor = path
        while cursor != root:
            need(not cursor.is_symlink(), "reserved_blob_path_escape_or_symlink");cursor = cursor.parent
        need(path.resolve(strict=True).is_relative_to(root), "reserved_blob_path_escape_or_symlink")
        need(path.is_file() and path.stat().st_size <= MAX_BLOB_BYTES, "bounded_reserved_blob_file_required")
        result[name] = path.read_bytes()
        need(sum(map(len, result.values())) <= MAX_INPUT_BYTES, "reserved_input_byte_capacity_exceeded")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reservation", type=Path, required=True);parser.add_argument("--reservation-sha256", required=True)
    parser.add_argument("--input-root", type=Path, required=True);parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args();raw = args.reservation.read_bytes();reservation = _reservation(raw, args.reservation_sha256)
    result = replay_reserved(raw, read_reserved_blobs(args.input_root, reservation), expected_reservation_raw_sha256=args.reservation_sha256)
    args.output.mkdir(parents=False, exist_ok=False)
    output = args.output/"development-replay-v3.json";data = canonical(result.authorized_record())+b"\n"
    fd = os.open(output, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:stream.write(data);stream.flush();os.fsync(stream.fileno())
    print(json.dumps({"kind":KIND, "logical_result_sha256":result.authorized_record()["logical_result_sha256"],
                      "measured_live_inference":False}), flush=True)


if __name__ == "__main__":main()
