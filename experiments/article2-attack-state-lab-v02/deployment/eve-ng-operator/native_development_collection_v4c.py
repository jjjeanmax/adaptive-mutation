"""Prospective V4c transport adapter around the frozen V4b comparison engine.

No services, source epochs, credentials or clients are created by import. Root
supplies existing pinned connections and one prepared owned controller. The
inner engine is explicitly a comparison artifact, never a historical V4b run.
Only the outer V4c verifier can return a full typed series after both actual
persistent worker exits. Source and admission binaries remain unchanged.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib.util
import json
import math
from pathlib import Path
import sys
import threading
import time
from types import FunctionType

from native_clock_channel_v4 import canonical, durable_write, require, sha
import native_persistent_root_transport_v4c as transport

HERE = Path(__file__).resolve().parent
COMPARISON_ENGINE_SHA = "bcfc2dc046db2753a6885f6a2f5388f0e878fc603471e3f7552ba854213dcf02"
COMPARISON_POLICY_SHA = "7d7c87f20a70cdd110eac0a07d274e46871bdf5611f7494f2bc58eaef145ef8d"
TRANSPORT_SHA = "9ccb3134419d283ca9912659ae690c4a7bac6bf6b5f056887c7c765e9912a385"
CLOCK_SHA = "6157fff3ea418e282fca85b1294e39c02340c5218bf4beeffe1dd925a01ecb54"
ASSETS = ("DMZ", "INTERNAL")


def _comparison_module():
    path = HERE/"native_development_collection_v4b.py"
    require(sha(path.read_bytes()) == COMPARISON_ENGINE_SHA, "frozen_V4b_comparison_engine_changed")
    name = "_native_V4c_pinned_V4b_comparison"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    require(sha(path.read_bytes()) == COMPARISON_ENGINE_SHA, "comparison_source_changed_during_import")
    return module


@dataclass(frozen=True)
class NativeCollectionPolicyV4c:
    schema_version: int = 4
    kind: str = "prospective_native_development_persistent_transport_v4c"
    comparison_engine_sha256: str = COMPARISON_ENGINE_SHA
    comparison_schedule_policy_sha256: str = COMPARISON_POLICY_SHA
    transport_module_sha256: str = TRANSPORT_SHA
    worker_source_sha256: str = "7d3d6c4e543fe2e369df85781b8eaac34c3430120b1738b38b39e30e24df2f5c"
    clock_module_sha256: str = CLOCK_SHA
    poll_count: int = 12
    poll_period_seconds: float = 4.0
    clock_capsules_per_asset: int = 13
    source_epoch_max_seconds: int = 60
    max_artifact_bytes: int = 272*1024*1024
    worker_external_timeout_seconds: int = 90
    maximum_worker_age_at_source_origin_seconds: float = 15.0
    maximum_setup_to_first_poll_seconds: float = 10.0
    reserved_final_poll_and_clock_seconds: float = 3.5
    minimum_source_tail_margin_seconds: float = 2.5
    worker_close_budget_seconds: float = 5.0
    minimum_worker_tail_margin_seconds: float = 5.0
    client_wall_seconds: int = 25
    client_launch_budget_seconds: int = 5
    minimum_READY_extra_margin_seconds: float = 5.0
    client_barrier_seconds: int = 10
    minimum_client_barrier_extra_margin_seconds: float = 1.0

    def validate(self):
        expected = asdict(type(self)())
        require(asdict(self) == expected and all(type(v) is type(expected[k]) for k, v in asdict(self).items()),
                "different_native_transport_budget_requires_new_policy")
        require(self.maximum_setup_to_first_poll_seconds+(self.poll_count-1)*self.poll_period_seconds+
                self.reserved_final_poll_and_clock_seconds+self.minimum_source_tail_margin_seconds <=
                self.source_epoch_max_seconds, "V4c_source_budget_does_not_fit_frozen_60s")
        require(self.maximum_worker_age_at_source_origin_seconds+self.source_epoch_max_seconds+
                len(ASSETS)*self.worker_close_budget_seconds+self.minimum_worker_tail_margin_seconds <=
                self.worker_external_timeout_seconds, "V4c_worker_budget_does_not_fit_90s")
        require(self.clock_capsules_per_asset <= 32, "unchanged_native_capsule_limit_exceeded")
        return self

    @classmethod
    def from_bytes(cls, raw, expected_sha256):
        require(type(raw) is bytes and sha(raw) == expected_sha256, "prospective_V4c_policy_pin_changed")
        value = json.loads(raw)
        require(set(value) == set(asdict(cls())), "closed_V4c_collection_policy_required")
        return cls(**value).validate()


@dataclass(frozen=True)
class NativeCollectionConfigV4c:
    run_id: str
    component_id: str
    reference_clock_id: str
    expected_host_key_fingerprints: dict


@dataclass(frozen=True)
class NativeCollectionOutcomeV4c:
    directory: Path
    status: str
    artifact_inventory_sha256: str
    comparison_artifact_inventory_sha256: str | None
    admission_inventory_sha256: str | None
    native_profile_sha256: str | None
    transport_profile_sha256: str | None
    source_receipt_sha256: str


def _json(path, value):
    durable_write(path, canonical(value)+b"\n")


def _check_public_TCB():
    require(Path(transport.__file__).resolve() == HERE/"native_persistent_root_transport_v4c.py" and
            sha(Path(transport.__file__).read_bytes()) == TRANSPORT_SHA,
            "actual_pinned_persistent_transport_module_required")
    require(sha((HERE/"native_clock_channel_v4.py").read_bytes()) == CLOCK_SHA and
            transport.WORKER_SHA256 == NativeCollectionPolicyV4c().worker_source_sha256,
            "unchanged_clock_or_persistent_worker_source_required")


class _BudgetedClient:
    """Adds real READY slack without changing the owned frozen client body."""
    def __init__(self, original, policy, directory, wall_ns):
        self.original, self.policy, self.directory, self.wall_ns = original, policy, directory, wall_ns
        self.launch_epoch = None

    def __getattr__(self, name):
        return getattr(self.original, name)

    def start(self):
        result = self.original.start()
        launch = result.get("launch_reference_epoch")
        require(type(launch) in (int, float) and math.isfinite(launch),
                "actual_owned_client_launch_epoch_required_before_READY")
        self.launch_epoch = launch
        return result

    def release(self, ready):
        now = self.wall_ns()/1e9
        remaining = ready["last_scheduled_capture_epoch"]-now
        required = (self.policy.client_wall_seconds+self.policy.client_launch_budget_seconds+
            self.policy.minimum_READY_extra_margin_seconds)
        barrier_remaining = self.policy.client_barrier_seconds-(now-self.launch_epoch)
        budget = {"kind":"actual_V4c_pre_release_budget", "reference_epoch":now,
            "remaining_capture_seconds":remaining, "required_capture_seconds":required,
            "actual_client_barrier_remaining_seconds":barrier_remaining,
            "required_barrier_seconds":self.policy.client_launch_budget_seconds+
                self.policy.minimum_client_barrier_extra_margin_seconds,
            "no_control_send_or_stimulus_yet":True}
        _json(self.directory/"actual-READY-release-budget.json", budget)
        require(remaining >= required and barrier_remaining >= budget["required_barrier_seconds"],
                "V4c_actual_READY_slack_insufficient_no_release")
        return self.original.release(dict(ready, explicit_transport_version="V4c",
            actual_extra_capture_margin_seconds=remaining-self.policy.client_wall_seconds-
                self.policy.client_launch_budget_seconds))


def _verified_worker_exits(directory, expected_workers):
    for asset in ASSETS:
        value = json.loads((directory/("worker-"+asset)/"worker-exit.json").read_bytes())
        require(set(value) == {"kind", "worker", "actual_SSH_exit_code", "stdout_suffix_bytes", "stderr_bytes", "queries"}
                and value["kind"] == "actual_persistent_root_SSH_worker_exit_v4c"
                and value["worker"] == expected_workers[asset] and type(value["actual_SSH_exit_code"]) is int
                and value["actual_SSH_exit_code"] == value["stdout_suffix_bytes"] == value["stderr_bytes"] == 0
                and type(value["queries"]) is int and value["queries"] == 12,
                "both_actual_clean_persistent_worker_exits_required_for_full_V4c_admission")


def _completed_source_budget(directory, policy):
    inner = directory/"comparison-engine"
    profile = json.loads((inner/"series/profile.json").read_bytes())
    schedule = json.loads((inner/"schedule.json").read_bytes())
    accounting = json.loads((inner/"attempt-accounting.json").read_bytes())
    origin = profile["native_delegated_admission_v3"]["run_origin_epoch"]
    last = [row for row in accounting["attempts"] if row["poll"] == policy.poll_count-1]
    require(len(last) == 2 and {row["asset_id"] for row in last} == set(ASSETS) and
            all(row["status"] == "captured" for row in last), "both_actual_final_source_polls_required")
    end = max(row["finished_reference_epoch"] for row in last)
    tail = end-schedule["last_scheduled_capture_epoch"]
    value = {"kind":"actual_completed_V4c_source_budget", "source_origin_epoch":origin,
        "last_poll_and_clock_completion_epoch":end, "last_poll_and_clock_tail_seconds":tail,
        "maximum_reserved_tail_seconds":policy.reserved_final_poll_and_clock_seconds,
        "actual_source_margin_seconds":policy.source_epoch_max_seconds-(end-origin),
        "required_source_margin_seconds":policy.minimum_source_tail_margin_seconds}
    _json(directory/"actual-completed-source-budget.json", value)
    require(0 <= tail <= policy.reserved_final_poll_and_clock_seconds and
            value["actual_source_margin_seconds"] >= policy.minimum_source_tail_margin_seconds,
            "actual_final_native_poll_or_clock_consumed_reserved_source_margin")
    return value


def collect_native_development_v4c(source_receipt_path, *, expected_source_sha256,
        connections, config, policy_raw, expected_policy_sha256, output_directory,
        client_controller, wall_ns=time.time_ns, perf_ns=time.perf_counter_ns,
        perf_counter=time.perf_counter, sleep=time.sleep):
    """New V4c outer run; fixed B schedule and genuine receiver remain unchanged.

    Configuration/source/module pins and persistent worker startup are completed
    before the inner source origin. Genuine runtime baseline and client security
    checks still execute at their original points and count against actual setup.
    A full series is never returned here; use the separately pinned verifier.
    """
    _check_public_TCB(); policy = NativeCollectionPolicyV4c.from_bytes(policy_raw, expected_policy_sha256)
    comparison = _comparison_module()
    native_config = comparison.NativeCollectionConfigV4b(**asdict(config)).validate()
    sources, activity_end = comparison.load_actual_native_sources(source_receipt_path, expected_source_sha256)
    comparison._validate_connections(connections, native_config)
    schedule_raw = (HERE/"native_development_collection_policy_v4b.json").read_bytes()
    comparison.NativeCollectionPolicyV4b.from_bytes(schedule_raw, COMPARISON_POLICY_SHA)
    directory = Path(output_directory).resolve()
    require(not directory.exists() and directory.parent.is_dir(), "new_explicit_V4c_collection_directory_required")
    directory.mkdir(mode=0o700)
    durable_write(directory/"prospective-policy.json", policy_raw)
    _json(directory/"reservation.json", {"kind":"prospective_native_V4c_transport_reservation",
        "config":asdict(config), "source_receipt_sha256":expected_source_sha256,
        "policy_sha256":expected_policy_sha256, "comparison_engine_sha256":COMPARISON_ENGINE_SHA,
        "comparison_schedule_policy_sha256":COMPARISON_POLICY_SHA,
        "historical_V4b_attempt_replaced":False, "formal_or_model_actions":False})
    workers, origins, outcome, launched = {}, {}, None, set()
    status, failure, profile_sha = "HOLD", None, None
    guarded = _BudgetedClient(client_controller, policy, directory, wall_ns)
    guard_lock = threading.Lock()
    try:
        require(wall_ns()/1e9+policy.source_epoch_max_seconds+policy.minimum_READY_extra_margin_seconds < activity_end,
                "fresh_native_context_with_real_horizon_margin_required")
        for asset in ASSETS:
            launched.add(asset)
            workers[asset] = transport.PersistentNativeRootV4c(connections[asset], asset, sources[asset]["boot_id"],
                directory/("worker-"+asset), config.reference_clock_id,
                expected_host_key_fingerprint=config.expected_host_key_fingerprints[asset],
                wall_ns=wall_ns, perf_ns=perf_ns)
            origins[asset] = json.loads((workers[asset].directory/"worker-ready-first-receipt.json").read_bytes())["reference_before_epoch"]
        prepared = wall_ns()/1e9
        profile = {"schema_version":4, "kind":"prospective_native_persistent_transport_profile_v4c",
            "prepared_reference_epoch":prepared, "config":asdict(config),
            "source_receipt_sha256":expected_source_sha256, "policy_sha256":expected_policy_sha256,
            "comparison_engine_sha256":COMPARISON_ENGINE_SHA, "comparison_policy_sha256":COMPARISON_POLICY_SHA,
            "transport_module_sha256":TRANSPORT_SHA, "worker_source_sha256":transport.WORKER_SHA256,
            "actual_workers":{asset:w.worker for asset, w in workers.items()},
            "worker_reference_before_launch_epoch":origins,
            "inner_engine_is_comparison_artifact_not_historical_V4b_attempt":True,
            "per_query_outcome_is_not_standalone_SSH_exit":True}
        profile_sha = sha(canonical(profile)); _json(directory/"transport-profile.json", profile)

        def persistent_collector(capture, selected_wall, selected_perf):
            require(selected_wall is wall_ns and selected_perf is perf_ns and capture is comparison.native_providers()[0],
                    "same_reference_clock_and_genuine_native_provider_required")
            def collect(query, route, *, expected_host_key_fingerprint, reference_clock_id, output_directory):
                asset = query["asset_id"]
                require(route.connection is connections[asset] and reference_clock_id == config.reference_clock_id and
                        expected_host_key_fingerprint == config.expected_host_key_fingerprints[asset],
                        "actual_pinned_worker_route_required")
                inner_profile = json.loads((directory/"comparison-engine/series/profile.json").read_bytes())
                origin = inner_profile["native_delegated_admission_v3"]["run_origin_epoch"]
                now = wall_ns()/1e9
                require(prepared <= origin <= now and all(0 <= origin-v <= policy.maximum_worker_age_at_source_origin_seconds
                        for v in origins.values()), "V4c_preparation_or_worker_age_does_not_fit_source_origin")
                if workers[asset].sequence == 0:
                    actual = {"kind":"actual_V4c_first_poll_budget", "asset_id":asset,
                        "source_origin_epoch":origin, "first_poll_before_epoch":now,
                        "actual_setup_seconds":now-origin,
                        "reserved_future_schedule_seconds":44.0,
                        "reserved_final_poll_and_clock_seconds":policy.reserved_final_poll_and_clock_seconds,
                        "minimum_source_tail_margin_seconds":policy.minimum_source_tail_margin_seconds,
                        "workers_prepared_before_source_origin":True}
                    with guard_lock:
                        _json(directory/("actual-first-poll-budget-"+asset+".json"), actual)
                    require(now-origin <= policy.maximum_setup_to_first_poll_seconds,
                            "V4c_actual_setup_exceeds_prospective_60s_budget_no_query")
                return workers[asset].collect(query, output_directory=output_directory)
            return collect

        # Isolated engine namespace: the imported frozen module is not patched.
        original = comparison.collect_native_development_v4b
        scope = dict(original.__globals__); scope["_collector"] = persistent_collector
        engine = FunctionType(original.__code__, scope, "isolated_V4b_comparison_using_explicit_V4c_transport",
            original.__defaults__, original.__closure__)
        engine.__kwdefaults__ = dict(original.__kwdefaults__ or {})
        outcome = engine(source_receipt_path, expected_source_sha256=expected_source_sha256,
            connections=connections, config=native_config, policy_raw=schedule_raw,
            expected_policy_sha256=COMPARISON_POLICY_SHA, output_directory=directory/"comparison-engine",
            client_controller=guarded, wall_ns=wall_ns, perf_ns=perf_ns, perf_counter=perf_counter, sleep=sleep)
        require(outcome.status == "complete_native_V4b_acquisition_pending_independent_verification",
                "V4c_comparison_acquisition_HOLD_originals_retained")
        _completed_source_budget(directory, policy)
        for asset in ASSETS:
            close_before = perf_ns()
            workers[asset].close()
            elapsed = (perf_ns()-close_before)/1e9
            _json(directory/("worker-"+asset+"-close-budget.json"), {"actual_close_seconds":elapsed,
                "maximum_close_seconds":policy.worker_close_budget_seconds})
            require(0 <= elapsed <= policy.worker_close_budget_seconds,
                    "actual_worker_close_exceeded_prospective_budget")
            require(wall_ns()/1e9-origins[asset] <= policy.worker_external_timeout_seconds-policy.minimum_worker_tail_margin_seconds,
                    "actual_worker_lifetime_consumed_reserved_exit_margin")
        _verified_worker_exits(directory, profile["actual_workers"])
        status = "complete_native_V4c_acquisition_workers_exited_pending_independent_verification"
    except BaseException as error:
        failure = {"error_type":type(error).__name__, "reason":str(error) if isinstance(error, ValueError) else "V4c_acquisition_failed"}
    finally:
        unresolved = sorted(launched-set(workers))
        for asset, worker in workers.items():
            if not worker.closed:
                try:
                    worker.close()
                except BaseException as error:
                    _json(directory/("worker-"+asset+"-close-HOLD.json"), {"error_type":type(error).__name__})
            if worker.failed or not worker.closed:
                unresolved.append(asset)
        if unresolved:
            status, failure = "HOLD", {"reason":"actual_persistent_worker_exit_unresolved_no_source_rotation", "assets":unresolved}
        value = {"kind":"native_development_collection_V4c_outcome", "status":status, "failure":failure,
            "source_receipt_sha256":expected_source_sha256, "policy_sha256":expected_policy_sha256,
            "transport_profile_sha256":profile_sha,
            "comparison_artifact_inventory_sha256":outcome.artifact_inventory_sha256 if outcome else None,
            "native_admission_inventory_sha256":outcome.admission_inventory_sha256 if outcome else None,
            "native_profile_sha256":outcome.profile_sha256 if outcome else None,
            "full_typed_admission_requires_both_actual_worker_exits":True,
            "no_source_rotation_until_all_owned_controls_and_workers_exit_verified":True,
            "historical_attempts_or_estimator_modified":False}
        total = sum(item["bytes"] for item in comparison._inventory(directory).values())
        if total > policy.max_artifact_bytes:
            status = value["status"] = "HOLD"
            value["failure"] = {"reason":"V4c_artifact_budget_exceeded_originals_retained"}
        _json(directory/"result.json", value)
        inventory = comparison._inventory(directory)
        artifact_sha = sha(canonical(inventory)); _json(directory/"sealed-artifact-inventory.json", inventory)
    return NativeCollectionOutcomeV4c(directory, status, artifact_sha,
        value["comparison_artifact_inventory_sha256"], value["native_admission_inventory_sha256"],
        value["native_profile_sha256"], profile_sha, expected_source_sha256)


def verify_native_development_collection_v4c(directory, *, expected_artifact_inventory_sha256,
        expected_transport_profile_sha256, expected_comparison_artifact_inventory_sha256,
        expected_admission_inventory_sha256, expected_native_profile_sha256, expected_policy_sha256):
    """Require full V4c custody and real worker exits before genuine full replay."""
    _check_public_TCB(); comparison = _comparison_module(); directory = Path(directory).resolve(strict=True)
    inventory = json.loads((directory/"sealed-artifact-inventory.json").read_bytes())
    require(sha(canonical(inventory)) == expected_artifact_inventory_sha256, "sealed_V4c_inventory_pin_changed")
    actual = comparison._inventory(directory); actual.pop("sealed-artifact-inventory.json", None)
    require(actual == inventory, "sealed_V4c_artifacts_changed_or_extra_file")
    NativeCollectionPolicyV4c.from_bytes((directory/"prospective-policy.json").read_bytes(), expected_policy_sha256)
    profile = json.loads((directory/"transport-profile.json").read_bytes())
    require(sha(canonical(profile)) == expected_transport_profile_sha256 and
            profile["transport_module_sha256"] == TRANSPORT_SHA and profile["worker_source_sha256"] == transport.WORKER_SHA256,
            "independently_pinned_V4c_transport_profile_required")
    result = json.loads((directory/"result.json").read_bytes())
    require(result["status"] == "complete_native_V4c_acquisition_workers_exited_pending_independent_verification" and
            result["transport_profile_sha256"] == expected_transport_profile_sha256 and
            result["comparison_artifact_inventory_sha256"] == expected_comparison_artifact_inventory_sha256 and
            result["native_admission_inventory_sha256"] == expected_admission_inventory_sha256 and
            result["native_profile_sha256"] == expected_native_profile_sha256,
            "incomplete_V4c_never_full_admitted")
    _verified_worker_exits(directory, profile["actual_workers"])
    budget = json.loads((directory/"actual-completed-source-budget.json").read_bytes())
    require(budget["actual_source_margin_seconds"] >= NativeCollectionPolicyV4c().minimum_source_tail_margin_seconds and
            0 <= budget["last_poll_and_clock_tail_seconds"] <= NativeCollectionPolicyV4c().reserved_final_poll_and_clock_seconds,
            "independently_pinned_V4c_actual_source_margin_required")
    return comparison.verify_native_development_collection_v4b(directory/"comparison-engine",
        expected_artifact_inventory_sha256=expected_comparison_artifact_inventory_sha256,
        expected_admission_inventory_sha256=expected_admission_inventory_sha256,
        expected_profile_sha256=expected_native_profile_sha256, expected_policy_sha256=COMPARISON_POLICY_SHA)
