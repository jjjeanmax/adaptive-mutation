"""Prospective concurrent DEVELOPMENT API acquisition V4e.

New client envelope: physical60s (owned TERM58 + kill grace2 outside this
collector), launch5s and genuine READY/release slack5s. The source schedule
remains40 polls at2s,41 clock capsules and80s; V3 reader/admission, event/byte
limits, native limits and the original V4 implementation are unchanged.
Root supplies an owned bounded callback and later verifies actual HTTP/native
overlap from genuine sources. This collector alone makes no overlap claim.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
API_PATH = HERE.parent/"corporate-services-v3/api_capture_admission_v3.py"
API_PROVIDER_SHA256 = "b4447a91f178ab44e083778a9c8f29081efce5d02900508fde926fa0e98b8a72"
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
from api_clock_channel_v4 import ActualClockChannel, canonical, durable_write, require, sha


def api_provider():
    require(sha(API_PATH.read_bytes()) == API_PROVIDER_SHA256, "genuine_V3_API_provider_changed")
    if str(API_PATH.parent) not in sys.path:
        sys.path.insert(0, str(API_PATH.parent))
    import api_capture_admission_v3 as api
    require(Path(api.__file__).resolve() == API_PATH and api._MODULE_SHA == API_PROVIDER_SHA256,
            "genuine_V3_API_provider_shadowed")
    return api


@dataclass(frozen=True)
class CollectionPolicyV4e:
    schema_version: int = 4
    kind: str = "prospective_API_concurrent_development_collection_v4e"
    poll_count: int = 40
    poll_period_seconds: float = 2.0
    maximum_start_jitter_seconds: float = .25
    pre_clock_samples: int = 2
    expected_clock_capsules: int = 41
    slot_envelope_seconds: int = 80
    client_wall_seconds: int = 60
    minimum_READY_extra_margin_seconds: float = 5.0
    launch_budget_seconds: int = 5
    max_total_events: int = 10000
    max_series_bytes: int = 128*1024*1024
    max_artifact_bytes: int = 272*1024*1024

    def validate(self):
        expected = asdict(CollectionPolicyV4e())
        require(asdict(self) == expected and all(type(value) is type(expected[key])
                for key, value in asdict(self).items()), "new_collection_schedule_requires_new_policy_version")
        require(self.poll_count+1 <= 150 and self.poll_count+2 <= 63,
                "API_clock_capacity_exceeded")
        require(self.client_wall_seconds+self.launch_budget_seconds+self.minimum_READY_extra_margin_seconds <
                (self.poll_count-1)*self.poll_period_seconds, "client_deadline_not_covered_by_policy")
        return self

    @classmethod
    def from_bytes(cls, raw, expected_sha256):
        require(isinstance(raw, bytes) and sha(raw) == expected_sha256,
                "prospective_collection_policy_pin_changed")
        value = json.loads(raw)
        require(set(value) == set(asdict(cls())), "closed_V4_collection_policy_required")
        return cls(**value).validate()


@dataclass(frozen=True)
class CollectionConfigV4e:
    run_id: str
    planned_arm_label: str
    reference_clock_id: str
    expected_host_key_fingerprints: dict
    route: tuple = ("SOC", "INTERNAL")
    api_addresses: dict = field(default_factory=lambda: {
        "SOC":"192.168.125.20", "INTERNAL":"10.10.40.5"})
    prior_producer_ids: tuple = ()

    def validate(self):
        require(re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", self.run_id) is not None,
                "explicit_bounded_V4_run_id_required")
        require(self.planned_arm_label in {"own-1", "error-1", "own-5", "error-5", "own-20", "error-20"},
                "pre_reserved_capacity_arm_required")
        require(isinstance(self.reference_clock_id, str) and 1 <= len(self.reference_clock_id) <= 256
                and all(ord(c) >= 32 for c in self.reference_clock_id), "reference_clock_ID_required")
        require(self.route in (("SOC", "INTERNAL"), ("INTERNAL",)) and
                set(self.expected_host_key_fingerprints) == set(self.route), "pinned_API_role_route_required")
        require(all(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin) for pin in
                    self.expected_host_key_fingerprints.values()), "root_reserved_SSH_pins_required")
        require(set(self.api_addresses) == set(self.route) and
                all(isinstance(value, str) and len(value) <= 253 for value in self.api_addresses.values()),
                "explicit_API_address_metadata_required")
        require(len(set(self.prior_producer_ids)) == len(self.prior_producer_ids),
                "prior_capacity_producer_inventory_repeats")
        return self


@dataclass(frozen=True)
class CollectionOutcomeV4e:
    directory: Path
    status: str
    artifact_inventory_sha256: str
    admission_inventory_sha256: str | None
    profile_sha256: str
    source_receipt_sha256: str


def _json(path, value):
    durable_write(path, canonical(value)+b"\n")


def _read_pinned(path, digest):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and
            not getattr(path.lstat(), "st_file_attributes", 0) & 0x400, "nonreparse_regular_input_required")
    raw = path.read_bytes()
    require(sha(raw) == digest, "independent_source_or_inventory_pin_changed")
    return raw


def load_actual_empty_source(path, expected_sha256, config):
    """Verify a root-witnessed source; the genuine reader later checks live OS/FD.

    Source age is not a clock bound when the producer has emitted no events.
    An old or forged `empty` statement cannot bypass the first live empty read.
    """
    api = api_provider()
    value = api.strict(_read_pinned(path, expected_sha256))
    result = value.get("result", {})
    require(value.get("exit_code") == 0 and result.get("status") ==
            "new_API_V3_active_same_port_actual_producer_baseline_required", "actual_API_activation_receipt_required")
    source = result["actual_source"]
    metadata = source["producer_enrollment_public"]
    core = api._core()
    core.validate_enrollment(metadata)
    old = metadata["legacy_metadata_v2"]
    require(source["asset_id"] == "INTERNAL" and source["boot_id"] == old["boot_id"] and
            source["case_id"] == old["case_id"] and source["producer_id"] == old["producer_id"] and
            source["pid"] == old["pid"] and type(source["pid"]) is int and source["pid"] > 0 and
            type(source["start_ticks"]) is int and source["start_ticks"] > 0 and
            re.fullmatch(r"[0-9a-f]{32}", source["invocation_id"]), "actual_API_source_epoch_differs")
    require(source["producer_id"] not in config.prior_producer_ids, "capacity_arm_requires_unused_producer")
    require(source["source_sha256"] == core.source_pins() and source["unit_sha256"] == api.UNIT_SHA and
            sha(core.canonical(metadata)+b"\n") == source["producer_enrollment_raw_sha256"] and
            sha(core.canonical(metadata)) == source["producer_enrollment_canonical_sha256"],
            "actual_source_module_unit_or_enrollment_pin_changed")
    journal = source["journal"]
    require(journal["bytes"] == 0 and journal["uid"] == 999 and journal["gid"] == 987 and
            journal["mode"] == 0o600, "fresh_actual_empty_API_producer_required")
    return source, metadata


class _GenuineRootConnection:
    """Elevate only the exact unchanged public reader command, never a shell hook."""
    def __init__(self, connection, api):
        self.connection = connection
        script = "import base64;exec(compile(base64.b64decode("+repr(
            base64.b64encode(api.reader_source()).decode())+"),'<enrolled-api-v3-root-reader>','exec'))"
        self.command = "/usr/bin/python3 -c "+shlex.quote(script)

    def get_transport(self):
        return self.connection.get_transport()

    def exec_command(self, command, **kwargs):
        require(command == self.command and kwargs == {"timeout":30}, "only_genuine_enrolled_API_reader_allowed")
        return self.connection.exec_command("sudo -n -- "+command.replace(
            "/usr/bin/python3 -c ", "/usr/bin/python3 -B -c ", 1), **kwargs)


def _profile(api, source, metadata, config, policy, origin):
    old = metadata["legacy_metadata_v2"]
    return {"api_capture_admission_v3": {
        "schema_version":3, "kind":api.ENROLLMENT_KIND, "run_id":config.run_id,
        "reference_clock_id":config.reference_clock_id, "run_origin_epoch":origin,
        "observer_epoch_id":str(uuid.uuid4()), "source_boot_id":source["boot_id"],
        "producer_enrollment_raw_sha256":source["producer_enrollment_raw_sha256"],
        "provider_module_sha256":api._MODULE_SHA, "reader_source_sha256":sha(api.reader_source()),
        "source_sha256":source["source_sha256"], "unit_sha256":source["unit_sha256"],
        "issuer_id":old["issuer_id"], "public_key_sha256":old["public_key_sha256"],
        "transport":{"route":list(config.route), "host_key_fingerprints":config.expected_host_key_fingerprints},
        "max_total_events":policy.max_total_events, "max_total_bytes":policy.max_series_bytes}}


def _binding(capture, source):
    b = capture["binding"]
    require(b["pid"] == source["pid"] and b["startticks"] == source["start_ticks"] and
            b["boot_id"] == source["boot_id"] and b["invocation_id"] == source["invocation_id"] and
            b["journal_device"] == source["journal"]["device"] and
            b["journal_inode"] == source["journal"]["inode"] and
            b["writer_fd"] == source["journal"]["fd"], "live_API_epoch_or_append_FD_changed")


def _validate_connections(connections, config):
    for role, connection in connections:
        transport = connection.get_transport()
        require(transport is not None and transport.is_active() and transport.is_authenticated(),
                "authenticated_API_operator_route_required")
        fingerprint = "SHA256:"+base64.b64encode(hashlib.sha256(
            transport.get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
        require(fingerprint == config.expected_host_key_fingerprints[role], "reserved_API_host_key_differs")


def _inventory(directory):
    result = {}
    for path in sorted(directory.rglob("*")):
        require(not path.is_symlink() and not getattr(path.lstat(), "st_file_attributes", 0) & 0x400,
                "collection_artifact_reparse_refused")
        if path.is_file():
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda:stream.read(1024*1024), b""):
                    digest.update(chunk)
            result[path.relative_to(directory).as_posix()] = {"bytes":path.stat().st_size, "sha256":digest.hexdigest()}
    return result


def collect_api_development_v4e(source_receipt_path, *, expected_source_sha256,
        connections, config, policy_raw, expected_policy_sha256, output_directory,
        on_ready_callback=None, wall_ns=time.time_ns, perf_counter=time.perf_counter,
        sleep=time.sleep):
    """Collect one prospective arm. Never retry a failed poll or launch callback.

    Connections are supplied as enrolled `(role, Paramiko SSHClient)` pairs.
    Root must prepare the callback's frozen inputs before this call. A callback
    may release a separately supervised owned payload; callback completion does
    not prove that payload exited. The joint operator verifies its actual exit.
    Clock/reference providers are part of the enrolled operator TCB.
    """
    config.validate()
    policy = CollectionPolicyV4e.from_bytes(policy_raw, expected_policy_sha256)
    api = api_provider()
    source, metadata = load_actual_empty_source(source_receipt_path, expected_source_sha256, config)
    require(isinstance(connections, (list, tuple)) and tuple(r for r, _ in connections) == config.route,
            "actual_enrolled_connection_route_required")
    _validate_connections(connections, config)
    require(callable(on_ready_callback), "owned_bounded_V4e_READY_callback_required")
    directory = Path(output_directory).resolve()
    require(not directory.exists() and directory.parent.is_dir(), "new_collection_output_directory_required")
    directory.mkdir(mode=0o700)
    durable_write(directory/"prospective-policy.json", policy_raw)
    _json(directory/"reservation.json", {"schema_version":4, "kind":"prospective_API_concurrent_component_reservation_v4e",
        "config":asdict(config), "policy_sha256":expected_policy_sha256,
        "source_receipt_sha256":expected_source_sha256, "source_epoch":{
            k:source[k] for k in ("boot_id", "case_id", "producer_id", "pid", "start_ticks", "invocation_id")},
        "fresh_producer_per_arm":True, "arm_and_fixture_are_provenance_not_state_GT_or_features":True})
    origin = wall_ns()/1e9
    profile = _profile(api, source, metadata, config, policy, origin)
    profile_sha = sha(api.canonical(profile))
    enrollment = api.verify_enrollment(profile, expected_profile_sha256=profile_sha)
    series = api.DurableAPIAcquisitionSeriesV3(directory/"series", enrollment)
    reader_connections = list(connections[:-1])+[(connections[-1][0], _GenuineRootConnection(connections[-1][1], api))]
    clocks = None
    attempts, callback_future, executor = [], None, None
    status, failure, admission_sha = "HOLD", None, None
    try:
        clocks = ActualClockChannel(connections[-1][1], "INTERNAL", source["boot_id"],
            directory/"clock-INTERNAL", config.reference_clock_id, wall_ns=wall_ns)
        clocks.sample(); clocks.sample(); clocks.capsule()
        anchor, anchor_epoch = perf_counter(), wall_ns()/1e9
        last_poll_epoch = anchor_epoch+(policy.poll_count-1)*policy.poll_period_seconds
        _json(directory/"schedule.json", {"poll_count":policy.poll_count,
            "period_seconds":policy.poll_period_seconds, "reference_anchor_epoch":anchor_epoch,
            "monotonic_anchor_seconds":anchor, "last_scheduled_capture_epoch":last_poll_epoch,
            "slot_envelope_seconds":policy.slot_envelope_seconds, "catchup_or_retry":False})
        for index in range(policy.poll_count):
            due = anchor+index*policy.poll_period_seconds
            while perf_counter() < due:
                sleep(min(.05, max(0, due-perf_counter())))
            if perf_counter()-due > policy.maximum_start_jitter_seconds:
                attempts.append({"poll":index, "status":"missed_no_catchup",
                    "scheduled_reference_epoch":anchor_epoch+index*policy.poll_period_seconds,
                    "observed_lateness_seconds":perf_counter()-due})
                raise ValueError("fixed_API_collection_cadence_overrun_no_catchup")
            folder = directory/("poll-%03d" % index)
            folder.mkdir(mode=0o700)
            raw = receipt = None
            post_clock_started = False
            attempt = {"poll":index, "scheduled_reference_epoch":anchor_epoch+index*policy.poll_period_seconds,
                       "started_reference_epoch":wall_ns()/1e9, "status":"failed"}
            try:
                raw, receipt = api.collect_root_prefix_v3(enrollment, metadata, reader_connections, folder)
                series.append(raw, receipt)
                capture = api.strict(raw)
                _binding(capture, source)
                post_clock_started = True
                clocks.sample()
                clock_raw, clock_receipt = clocks.capsule()
                if index == 0:
                    require(capture["complete_prefix_bytes"] == capture["retained_incomplete_tail_bytes"] == 0,
                            "baseline_not_empty_no_client_release")
                    local = {"capture.json":sha(raw), "receipt.json":sha(receipt),
                             "clock.json":sha(clock_raw), "clock-receipt.json":sha(clock_receipt)}
                    # Genuine clock/source/PID/FD/signature admission, before READY.
                    api.verify_api_capture_v3(raw, clock_raw, receipt, clock_receipt, enrollment,
                        expected_input_inventory_sha256=sha(api.canonical(local)))
                    ready = {"kind":"API_DEVELOPMENT_V4E_READY", "directory":str(directory),
                        "run_id":config.run_id, "planned_arm_label":config.planned_arm_label,
                        "producer_id":source["producer_id"], "case_id":source["case_id"],
                        "source_epoch":{k:source[k] for k in ("boot_id", "pid", "start_ticks", "invocation_id")},
                        "profile_sha256":profile_sha, "policy_sha256":expected_policy_sha256,
                        "source_receipt_sha256":expected_source_sha256,
                        "ready_reference_epoch":wall_ns()/1e9, "last_scheduled_capture_epoch":last_poll_epoch,
                        "client_wall_seconds":policy.client_wall_seconds, "launch_budget_seconds":policy.launch_budget_seconds,
                        "minimum_READY_extra_margin_seconds":policy.minimum_READY_extra_margin_seconds}
                    require(last_poll_epoch-ready["ready_reference_epoch"] >=
                            policy.client_wall_seconds+policy.launch_budget_seconds+policy.minimum_READY_extra_margin_seconds,
                            "insufficient_capture_horizon_no_client_release")
                    _json(directory/"READY.json", ready)
                    if on_ready_callback is not None:
                        executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="API-V4-fixed-client")
                        def checked_release():
                            now = wall_ns()/1e9
                            required = policy.client_wall_seconds+policy.launch_budget_seconds+policy.minimum_READY_extra_margin_seconds
                            budget = {"kind":"API_V4e_actual_callback_release_budget",
                                "checked_reference_epoch":now, "last_scheduled_capture_epoch":last_poll_epoch,
                                "remaining_seconds":last_poll_epoch-now, "required_seconds":required,
                                "client_physical_bound_seconds":policy.client_wall_seconds,
                                "launch_budget_seconds":policy.launch_budget_seconds,
                                "extra_margin_seconds":policy.minimum_READY_extra_margin_seconds}
                            _json(directory/"actual-client-release-budget.json", budget)
                            require(budget["remaining_seconds"] >= required,
                                    "V4e_release_horizon_exhausted_no_client_release")
                            released = dict(ready)
                            released["actual_release_budget"] = budget
                            return on_ready_callback(released)
                        callback_future = executor.submit(checked_release)
                attempt["status"] = "captured"
            except BaseException as error:
                # The genuine collector durably writes before semantic validation.
                # Preserve a returned failed raw poll in the series when possible.
                if raw is None and (folder/"capture.json").exists() and (folder/"receipt.json").exists():
                    raw, receipt = (folder/"capture.json").read_bytes(), (folder/"receipt.json").read_bytes()
                    if raw:
                        series.append(raw, receipt)
                if not post_clock_started:
                    try:
                        clocks.sample(); clocks.capsule()
                        attempt["post_failure_clock_retained"] = True
                    except BaseException as clock_error:
                        attempt["post_failure_clock_error_type"] = type(clock_error).__name__
                attempt.update(error_type=type(error).__name__, reason=str(error) if isinstance(error, ValueError) else "API_poll_failed")
                raise
            finally:
                attempt["finished_reference_epoch"] = wall_ns()/1e9
                attempts.append(attempt)
                _json(directory/("poll-%03d-attempt.json" % index), attempt)
        status = "complete_API_V4e_acquisition_pending_independent_verification"
    except BaseException as error:
        failure = {"error_type":type(error).__name__, "reason":str(error) if isinstance(error, ValueError) else "API_collection_failed"}
    finally:
        for index in range(len(attempts), policy.poll_count):
            attempts.append({"poll":index, "status":"not_attempted_after_HOLD", "catchup_or_retry":False})
        if clocks is not None:
            try:
                clocks.close()
            except BaseException as error:
                status, failure = "HOLD", {"error_type":type(error).__name__, "reason":"API_clock_close_failed"}
        try:
            series.finalize()
        except BaseException as error:
            status, failure = "HOLD", {"error_type":type(error).__name__, "reason":"API_series_finalize_failed"}
        callback_record = {"requested":on_ready_callback is not None, "submitted_once":callback_future is not None}
        if callback_future is not None:
            try:
                callback_value = callback_future.result(timeout=1)
                callback_record.update(finished=True, result=json.loads(canonical(callback_value)))
            except FutureTimeout:
                status = "HOLD"
                callback_record.update(finished=False, reason="bounded_client_not_finished_by_capture_end_no_retry_or_kill")
            except BaseException as error:
                status = "HOLD"
                callback_record.update(finished=True, error_type=type(error).__name__)
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)
        _json(directory/"attempt-accounting.json", {"attempts":attempts, "planned_polls":policy.poll_count,
            "clock_capsules":len(clocks.capsules) if clocks else 0, "callback":callback_record})
        if (directory/"series/acquisition-series.json").exists() and clocks and clocks.capsules:
            locations = {p.name:p.relative_to(directory).as_posix() for p in sorted(series.directory.iterdir())}
            for n in range(len(clocks.capsules)):
                names = ("clock.json", "clock-receipt.json") if n == 0 else (
                    "clock-extra-%04d.json" % n, "clock-receipt-extra-%04d.json" % n)
                for name, physical in zip(names, ("clock-%03d.json" % n, "clock-receipt-%03d.json" % n)):
                    locations[name] = (clocks.directory/physical).relative_to(directory).as_posix()
            inputs = {name:sha((directory/path).read_bytes()) for name, path in locations.items()}
            admission_sha = sha(api.canonical(inputs))
            _json(directory/"admission-input-locations.json", locations)
            _json(directory/"admission-input-inventory.json", inputs)
        total = sum(item["bytes"] for item in _inventory(directory).values())
        if total > policy.max_artifact_bytes:
            status, failure = "HOLD", {"reason":"V4_artifact_budget_exceeded_originals_retained"}
        _json(directory/"result.json", {"kind":"API_development_collection_v4e_outcome", "status":status,
            "failure":failure, "profile_sha256":profile_sha, "admission_input_inventory_sha256":admission_sha,
            "source_receipt_sha256":expected_source_sha256, "policy_sha256":expected_policy_sha256,
            "artifact_bytes_before_result":total, "HTTP_sent_by_collector":False,
            "owned_HTTP_payload_exit_verified_here":False,
            "callback_scope":"READY_control_only_not_payload_exit_attestation",
            "native_limits_or_receiver_wire_modified":False, "estimator_accuracy_measured":False})
        inventory = _inventory(directory)
        artifact_sha = sha(canonical(inventory))
        _json(directory/"sealed-artifact-inventory.json", inventory)
    return CollectionOutcomeV4e(directory, status, artifact_sha, admission_sha, profile_sha, expected_source_sha256)


def verify_api_development_collection_v4e(directory, *, expected_artifact_inventory_sha256,
        expected_admission_inventory_sha256, expected_profile_sha256, expected_policy_sha256):
    """Return the genuine immutable VerifiedAPIBatchV3 after full sealed replay."""
    api = api_provider()
    directory = Path(directory).resolve(strict=True)
    inventory = json.loads((directory/"sealed-artifact-inventory.json").read_bytes())
    require(sha(canonical(inventory)) == expected_artifact_inventory_sha256, "sealed_V4_inventory_pin_changed")
    observed = _inventory(directory)
    observed.pop("sealed-artifact-inventory.json", None)
    require(observed == inventory, "sealed_V4_artifacts_changed_or_extra_file")
    CollectionPolicyV4e.from_bytes((directory/"prospective-policy.json").read_bytes(), expected_policy_sha256)
    outcome = json.loads((directory/"result.json").read_bytes())
    require(outcome["status"] == "complete_API_V4e_acquisition_pending_independent_verification",
            "incomplete_or_failed_collection_never_admitted")
    accounting = json.loads((directory/"attempt-accounting.json").read_bytes())
    require(len(accounting["attempts"]) == 40 and accounting["clock_capsules"] == 41 and
            all(item["poll"] == index and item["status"] == "captured"
                for index, item in enumerate(accounting["attempts"])), "complete_fixed_V4_poll_and_clock_series_required")
    callback = accounting["callback"]
    require(callback.get("requested") is True and callback.get("submitted_once") is True and
            callback.get("finished") is True and "error_type" not in callback,
            "complete_V4e_READY_control_callback_required")
    budget = json.loads((directory/"actual-client-release-budget.json").read_bytes())
    schedule = json.loads((directory/"schedule.json").read_bytes())
    require(budget["kind"] == "API_V4e_actual_callback_release_budget" and
            budget["client_physical_bound_seconds"] == 60 and budget["launch_budget_seconds"] == 5 and
            budget["extra_margin_seconds"] == 5.0 and budget["required_seconds"] == 70.0 and
            budget["last_scheduled_capture_epoch"] == schedule["last_scheduled_capture_epoch"] and
            abs(budget["remaining_seconds"]-(budget["last_scheduled_capture_epoch"]-
                budget["checked_reference_epoch"])) < 1e-8 and budget["remaining_seconds"] >= 70.0,
            "actual_V4e_release_budget_required")
    inputs = json.loads((directory/"admission-input-inventory.json").read_bytes())
    require(sha(api.canonical(inputs)) == expected_admission_inventory_sha256,
            "root_pinned_API_input_inventory_changed")
    locations = json.loads((directory/"admission-input-locations.json").read_bytes())
    require(set(locations) == set(inputs), "complete_API_input_location_map_required")
    files = {}
    for name, relative in locations.items():
        path = (directory/relative).resolve(strict=True)
        require(path.is_relative_to(directory), "API_input_location_escapes_collection")
        files[name] = _read_pinned(path, inputs[name])
    profile = api.strict(files["profile.json"])
    enrollment = api.verify_enrollment(profile, expected_profile_sha256=expected_profile_sha256)
    raw, receipt = files.pop("clock.json"), files.pop("clock-receipt.json")
    extra = []
    for index in range(1, 41):
        extra.append((files.pop("clock-extra-%04d.json" % index), files.pop("clock-receipt-extra-%04d.json" % index)))
    return api.verify_api_capture_series_v3(files, raw, receipt, enrollment,
        expected_input_inventory_sha256=expected_admission_inventory_sha256, additional_clock_pairs=extra)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-prospective-policy", type=Path)
    args = parser.parse_args()
    policy = canonical(asdict(CollectionPolicyV4e().validate()))+b"\n"
    if args.write_prospective_policy:
        durable_write(args.write_prospective_policy, policy)
    print(json.dumps({"status":"prepared_no_SSH_HTTP_or_service_action", "policy_raw_sha256":sha(policy),
        "policy":json.loads(policy), "actual_collection":"Python callable with existing root-pinned connections only"}))


if __name__ == "__main__":
    main()
