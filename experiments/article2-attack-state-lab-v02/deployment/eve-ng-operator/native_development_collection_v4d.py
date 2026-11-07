"""Prospective V4d transport adapter around the frozen V4b comparison engine.

No services, source epochs, credentials or clients are created by import. Root
supplies existing pinned connections and one prepared owned controller. The
inner engine is explicitly a comparison artifact, never a historical V4b run.
Only the outer V4d verifier can return a full typed series after both actual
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
CLIENT_MODULE_SHA = "67eb4cb1010f0af4c06cb6125e21a3d927aeb96f859bbfc4238fd5a628671803"
CLIENT_TIMER_CONTRACT = {
    "schema_version":1, "kind":"native_owned_phase_timer_contract_v4d",
    "preparation_seconds":8, "waiting_barrier_seconds":20,
    "activity_seconds_after_validated_START":25,
    "planned_bootstrap_cleanup_reserve_seconds":2,
    "external_soft_timeout_seconds":55, "external_kill_grace_seconds":2,
    "external_hard_bound_seconds":57, "phase_timer":"SIGALRM_ITIMER_REAL",
    "barrier_origin":"after_successful_preparation_before_READY",
    "activity_origin":"after_exact_START_nonce",
    "preparation_timer_origin":"first_guarded_instruction_after_minimum_stdlib_bootstrap",
    "bootstrap_covered_by_external_guard":True}
CLIENT_TIMER_CONTRACT_SHA = sha(canonical(CLIENT_TIMER_CONTRACT))
ASSETS = ("DMZ", "INTERNAL")


def _comparison_module():
    path = HERE/"native_development_collection_v4b.py"
    require(sha(path.read_bytes()) == COMPARISON_ENGINE_SHA, "frozen_V4b_comparison_engine_changed")
    name = "_native_V4d_pinned_V4b_comparison"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    require(sha(path.read_bytes()) == COMPARISON_ENGINE_SHA, "comparison_source_changed_during_import")
    return module


@dataclass(frozen=True)
class NativeCollectionPolicyV4d:
    schema_version: int = 4
    kind: str = "prospective_native_development_persistent_transport_v4d"
    comparison_engine_sha256: str = COMPARISON_ENGINE_SHA
    comparison_schedule_policy_sha256: str = COMPARISON_POLICY_SHA
    transport_module_sha256: str = TRANSPORT_SHA
    worker_source_sha256: str = "7d3d6c4e543fe2e369df85781b8eaac34c3430120b1738b38b39e30e24df2f5c"
    clock_module_sha256: str = CLOCK_SHA
    client_module_sha256: str = CLIENT_MODULE_SHA
    client_timer_contract_sha256: str = CLIENT_TIMER_CONTRACT_SHA
    client_preparation_phase_seconds: int = 8
    client_parent_soft_timeout_seconds: int = 55
    client_parent_kill_grace_seconds: int = 2
    client_parent_physical_bound_seconds: int = 57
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
    client_barrier_seconds: int = 20
    minimum_client_barrier_extra_margin_seconds: float = 1.0

    def validate(self):
        expected = asdict(type(self)())
        require(asdict(self) == expected and all(type(v) is type(expected[k]) for k, v in asdict(self).items()),
                "different_native_transport_budget_requires_new_policy")
        require(self.maximum_setup_to_first_poll_seconds+(self.poll_count-1)*self.poll_period_seconds+
                self.reserved_final_poll_and_clock_seconds+self.minimum_source_tail_margin_seconds <=
                self.source_epoch_max_seconds, "V4d_source_budget_does_not_fit_frozen_60s")
        require(self.maximum_worker_age_at_source_origin_seconds+self.source_epoch_max_seconds+
                len(ASSETS)*self.worker_close_budget_seconds+self.minimum_worker_tail_margin_seconds <=
                self.worker_external_timeout_seconds, "V4d_worker_budget_does_not_fit_90s")
        require(self.clock_capsules_per_asset <= 32, "unchanged_native_capsule_limit_exceeded")
        require(self.client_preparation_phase_seconds+self.client_barrier_seconds+self.client_wall_seconds+2 ==
                self.client_parent_soft_timeout_seconds and self.client_parent_soft_timeout_seconds+
                self.client_parent_kill_grace_seconds == self.client_parent_physical_bound_seconds,
                "explicit_D_phase_parent_deadline_and_kill_grace_required")
        return self

    @classmethod
    def from_bytes(cls, raw, expected_sha256):
        require(type(raw) is bytes and sha(raw) == expected_sha256, "prospective_V4d_policy_pin_changed")
        value = json.loads(raw)
        require(set(value) == set(asdict(cls())), "closed_V4d_collection_policy_required")
        return cls(**value).validate()


@dataclass(frozen=True)
class NativeCollectionConfigV4d:
    run_id: str
    component_id: str
    reference_clock_id: str
    expected_host_key_fingerprints: dict


@dataclass(frozen=True)
class NativeCollectionOutcomeV4d:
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
            transport.WORKER_SHA256 == NativeCollectionPolicyV4d().worker_source_sha256,
            "unchanged_clock_or_persistent_worker_source_required")
    require(sha((HERE/"native_development_client_v4d.py").read_bytes()) == CLIENT_MODULE_SHA,
            "actual_pinned_new_D_phase_timer_client_required")


class _BudgetedClient:
    """Adds real READY slack without changing the owned frozen client body."""
    def __init__(self, original, policy, directory, wall_ns):
        self.original, self.policy, self.directory, self.wall_ns = original, policy, directory, wall_ns
        self.launch_epoch = self.barrier_lower = None
        self.start_attempted = False
        self.finish_started = False
        self.finish_done = threading.Event()
        self.finish_result = self.finish_error = None
        self.finish_lock = threading.Lock()

    def __getattr__(self, name):
        return getattr(self.original, name)

    def start(self):
        self.start_attempted = True
        result = self.original.start()
        launch = result.get("launch_reference_epoch")
        require(type(launch) in (int, float) and math.isfinite(launch),
                "actual_owned_client_launch_epoch_required_before_READY")
        require(result.get("timer_contract") == CLIENT_TIMER_CONTRACT and
                result.get("timer_contract_sha256") == self.policy.client_timer_contract_sha256,
                "actual_enforced_D_timer_contract_required_not_legacy_metadata")
        lower = result.get("barrier_start_reference_interval_lower_epoch")
        upper = result.get("barrier_start_reference_interval_upper_epoch")
        phases = result.get("native_phase_times_monotonic_ns")
        require(all(type(v) in (int, float) and math.isfinite(v) for v in (lower, upper)) and
                lower == launch <= upper <= self.wall_ns()/1e9 and
                type(phases) is dict and len(phases) >= 2 and
                all(type(v) is int and v > 0 for v in phases.values()),
                "actual_D_barrier_start_bracket_and_native_phase_clocks_required")
        self.launch_epoch = launch
        self.barrier_lower = lower
        return result

    def release(self, ready):
        now = self.wall_ns()/1e9
        remaining = ready["last_scheduled_capture_epoch"]-now
        required = (self.policy.client_wall_seconds+self.policy.client_launch_budget_seconds+
            self.policy.minimum_READY_extra_margin_seconds)
        barrier_remaining = self.policy.client_barrier_seconds-(now-self.barrier_lower)
        budget = {"kind":"actual_V4d_pre_release_budget", "reference_epoch":now,
            "remaining_capture_seconds":remaining, "required_capture_seconds":required,
            "actual_client_barrier_remaining_seconds":barrier_remaining,
            "barrier_remaining_is_conservative_from_start_interval_lower_bound":True,
            "required_barrier_seconds":self.policy.client_launch_budget_seconds+
                self.policy.minimum_client_barrier_extra_margin_seconds,
            "no_control_send_or_stimulus_yet":True}
        _json(self.directory/"actual-READY-release-budget.json", budget)
        require(remaining >= required and barrier_remaining >= budget["required_barrier_seconds"],
                "V4d_actual_READY_slack_insufficient_no_release")
        return self.original.release(dict(ready, explicit_collection_version="V4d", persistent_transport_version="V4c",
            actual_extra_capture_margin_seconds=remaining-self.policy.client_wall_seconds-
                self.policy.client_launch_budget_seconds))

    def finish(self):
        with self.finish_lock:
            require(not self.finish_started, "D_owned_client_finish_must_not_be_called_twice")
            self.finish_started = True
        try:
            self.finish_result = self.original.finish()
            return self.finish_result
        except BaseException as error:
            self.finish_error = error
            raise
        finally:
            self.finish_done.set()


def _owned_client_exit(value):
    return (type(value) is dict and value.get("owned_exit_verified") is True and
        value.get("client_group_exit_metadata", {}).get("owned_group_members") == [])


def _verify_complete_D_client(directory):
    inner = directory/"comparison-engine"
    start = json.loads((inner/"client-barrier.json").read_bytes())
    outcome = json.loads((inner/"client-outcome.json").read_bytes())
    require(start.get("timer_contract") == CLIENT_TIMER_CONTRACT and
            start.get("timer_contract_sha256") == CLIENT_TIMER_CONTRACT_SHA and
            outcome.get("complete") is True and outcome.get("activity_started") is True and
            outcome.get("activity_complete") is True and outcome.get("exit_code") == 0 and
            _owned_client_exit(outcome), "actual_D_activity_completion_and_owned_exit_required")


def _finish_owned_after_engine_HOLD(directory, guarded):
    """Drain an already ABORTed client once, never race an unresolved release."""
    inner = directory/"comparison-engine"
    accounting_path = inner/"attempt-accounting.json"
    if not guarded.start_attempted and not getattr(guarded.original, "started", False):
        return True
    require(accounting_path.exists(), "D_started_client_missing_accounting_exit_unresolved")
    accounting = json.loads(accounting_path.read_bytes())
    require(accounting.get("release_control_pending") is False,
            "D_release_control_pending_no_parallel_console_cleanup")
    require(getattr(guarded.original, "started", False),
            "D_start_attempt_without_owned_identity_remains_unresolved")
    if guarded.finish_started:
        require(guarded.finish_done.is_set() and guarded.finish_error is None,
                "D_existing_owned_finish_unresolved_no_parallel_console_cleanup")
        actual = guarded.finish_result
    elif getattr(guarded.original, "finished", False):
        # The actual D start() may already drain a preparation failure before
        # raising. Reuse that preserved exit proof; never call finish twice.
        actual = getattr(guarded.original, "last_outcome", None)
    else:
        require(not getattr(guarded.original, "released", False) and
                (inner/"client-owned-abort.json").exists() and
                not (inner/"client-owned-abort-error.json").exists(),
                "D_preSTART_cleanup_requires_existing_single_owned_ABORT")
        actual = guarded.finish()
    _json(directory/"actual-D-owned-client-outcome-after-HOLD.json", actual)
    require(_owned_client_exit(actual), "D_owned_client_exit_unresolved_no_source_rotation")
    return True


def _verified_worker_exits(directory, expected_workers):
    for asset in ASSETS:
        value = json.loads((directory/("worker-"+asset)/"worker-exit.json").read_bytes())
        require(set(value) == {"kind", "worker", "actual_SSH_exit_code", "stdout_suffix_bytes", "stderr_bytes", "queries"}
                and value["kind"] == "actual_persistent_root_SSH_worker_exit_v4c"
                and value["worker"] == expected_workers[asset] and type(value["actual_SSH_exit_code"]) is int
                and value["actual_SSH_exit_code"] == value["stdout_suffix_bytes"] == value["stderr_bytes"] == 0
                and type(value["queries"]) is int and value["queries"] == 12,
                "both_actual_clean_persistent_worker_exits_required_for_full_V4d_admission")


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
    value = {"kind":"actual_completed_V4d_source_budget", "source_origin_epoch":origin,
        "last_poll_and_clock_completion_epoch":end, "last_poll_and_clock_tail_seconds":tail,
        "maximum_reserved_tail_seconds":policy.reserved_final_poll_and_clock_seconds,
        "actual_source_margin_seconds":policy.source_epoch_max_seconds-(end-origin),
        "required_source_margin_seconds":policy.minimum_source_tail_margin_seconds}
    _json(directory/"actual-completed-source-budget.json", value)
    require(0 <= tail <= policy.reserved_final_poll_and_clock_seconds and
            value["actual_source_margin_seconds"] >= policy.minimum_source_tail_margin_seconds,
            "actual_final_native_poll_or_clock_consumed_reserved_source_margin")
    return value


def collect_native_development_v4d(source_receipt_path, *, expected_source_sha256,
        connections, config, policy_raw, expected_policy_sha256, output_directory,
        client_controller, wall_ns=time.time_ns, perf_ns=time.perf_counter_ns,
        perf_counter=time.perf_counter, sleep=time.sleep):
    """New V4d outer run; fixed B schedule and genuine receiver remain unchanged.

    Configuration/source/module pins and persistent worker startup are completed
    before the inner source origin. Genuine runtime baseline and client security
    checks still execute at their original points and count against actual setup.
    A full series is never returned here; use the separately pinned verifier.
    """
    _check_public_TCB(); policy = NativeCollectionPolicyV4d.from_bytes(policy_raw, expected_policy_sha256)
    comparison = _comparison_module()
    native_config = comparison.NativeCollectionConfigV4b(**asdict(config)).validate()
    sources, activity_end = comparison.load_actual_native_sources(source_receipt_path, expected_source_sha256)
    comparison._validate_connections(connections, native_config)
    schedule_raw = (HERE/"native_development_collection_policy_v4b.json").read_bytes()
    comparison.NativeCollectionPolicyV4b.from_bytes(schedule_raw, COMPARISON_POLICY_SHA)
    directory = Path(output_directory).resolve()
    require(not directory.exists() and directory.parent.is_dir(), "new_explicit_V4d_collection_directory_required")
    directory.mkdir(mode=0o700)
    durable_write(directory/"prospective-policy.json", policy_raw)
    _json(directory/"reservation.json", {"kind":"prospective_native_V4d_transport_reservation",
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
        profile = {"schema_version":4, "kind":"prospective_native_persistent_transport_profile_v4d",
            "prepared_reference_epoch":prepared, "config":asdict(config),
            "source_receipt_sha256":expected_source_sha256, "policy_sha256":expected_policy_sha256,
            "comparison_engine_sha256":COMPARISON_ENGINE_SHA, "comparison_policy_sha256":COMPARISON_POLICY_SHA,
            "transport_module_sha256":TRANSPORT_SHA, "worker_source_sha256":transport.WORKER_SHA256,
            "client_module_sha256":CLIENT_MODULE_SHA, "client_timer_contract":CLIENT_TIMER_CONTRACT,
            "client_timer_contract_sha256":CLIENT_TIMER_CONTRACT_SHA,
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
                        for v in origins.values()), "V4d_preparation_or_worker_age_does_not_fit_source_origin")
                if workers[asset].sequence == 0:
                    actual = {"kind":"actual_V4d_first_poll_budget", "asset_id":asset,
                        "source_origin_epoch":origin, "first_poll_before_epoch":now,
                        "actual_setup_seconds":now-origin,
                        "reserved_future_schedule_seconds":44.0,
                        "reserved_final_poll_and_clock_seconds":policy.reserved_final_poll_and_clock_seconds,
                        "minimum_source_tail_margin_seconds":policy.minimum_source_tail_margin_seconds,
                        "workers_prepared_before_source_origin":True}
                    with guard_lock:
                        _json(directory/("actual-first-poll-budget-"+asset+".json"), actual)
                    require(now-origin <= policy.maximum_setup_to_first_poll_seconds,
                            "V4d_actual_setup_exceeds_prospective_60s_budget_no_query")
                return workers[asset].collect(query, output_directory=output_directory)
            return collect

        # Isolated engine namespace: the imported frozen module is not patched.
        original = comparison.collect_native_development_v4b
        scope = dict(original.__globals__); scope["_collector"] = persistent_collector
        engine = FunctionType(original.__code__, scope, "isolated_V4b_comparison_using_explicit_V4d_transport",
            original.__defaults__, original.__closure__)
        engine.__kwdefaults__ = dict(original.__kwdefaults__ or {})
        outcome = engine(source_receipt_path, expected_source_sha256=expected_source_sha256,
            connections=connections, config=native_config, policy_raw=schedule_raw,
            expected_policy_sha256=COMPARISON_POLICY_SHA, output_directory=directory/"comparison-engine",
            client_controller=guarded, wall_ns=wall_ns, perf_ns=perf_ns, perf_counter=perf_counter, sleep=sleep)
        require(outcome.status == "complete_native_V4b_acquisition_pending_independent_verification",
                "V4d_comparison_acquisition_HOLD_originals_retained")
        _verify_complete_D_client(directory)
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
        status = "complete_native_V4d_acquisition_workers_exited_pending_independent_verification"
    except BaseException as error:
        failure = {"error_type":type(error).__name__, "reason":str(error) if isinstance(error, ValueError) else "V4d_acquisition_failed"}
    finally:
        owned_client_exit_verified = False
        try:
            if outcome is not None and status != "complete_native_V4d_acquisition_workers_exited_pending_independent_verification":
                owned_client_exit_verified = _finish_owned_after_engine_HOLD(directory, guarded)
            elif status == "complete_native_V4d_acquisition_workers_exited_pending_independent_verification":
                owned_client_exit_verified = _owned_client_exit(guarded.finish_result)
        except BaseException as cleanup_error:
            _json(directory/"D-owned-client-cleanup-HOLD.json", {"error_type":type(cleanup_error).__name__,
                "reason":str(cleanup_error) if isinstance(cleanup_error, ValueError) else "owned_D_client_exit_unresolved",
                "no_second_ABORT_or_parallel_console_command":True})
            status = "HOLD"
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
        value = {"kind":"native_development_collection_V4d_outcome", "status":status, "failure":failure,
            "source_receipt_sha256":expected_source_sha256, "policy_sha256":expected_policy_sha256,
            "transport_profile_sha256":profile_sha,
            "comparison_artifact_inventory_sha256":outcome.artifact_inventory_sha256 if outcome else None,
            "native_admission_inventory_sha256":outcome.admission_inventory_sha256 if outcome else None,
            "native_profile_sha256":outcome.profile_sha256 if outcome else None,
            "full_typed_admission_requires_both_actual_worker_exits":True,
            "actual_D_owned_client_exit_verified":owned_client_exit_verified,
            "no_source_rotation_until_all_owned_controls_and_workers_exit_verified":True,
            "historical_attempts_or_estimator_modified":False}
        total = sum(item["bytes"] for item in comparison._inventory(directory).values())
        if total > policy.max_artifact_bytes:
            status = value["status"] = "HOLD"
            value["failure"] = {"reason":"V4d_artifact_budget_exceeded_originals_retained"}
        _json(directory/"result.json", value)
        inventory = comparison._inventory(directory)
        artifact_sha = sha(canonical(inventory)); _json(directory/"sealed-artifact-inventory.json", inventory)
    return NativeCollectionOutcomeV4d(directory, status, artifact_sha,
        value["comparison_artifact_inventory_sha256"], value["native_admission_inventory_sha256"],
        value["native_profile_sha256"], profile_sha, expected_source_sha256)


def verify_native_development_collection_v4d(directory, *, expected_artifact_inventory_sha256,
        expected_transport_profile_sha256, expected_comparison_artifact_inventory_sha256,
        expected_admission_inventory_sha256, expected_native_profile_sha256, expected_policy_sha256):
    """Require full V4d custody and real worker exits before genuine full replay."""
    _check_public_TCB(); comparison = _comparison_module(); directory = Path(directory).resolve(strict=True)
    inventory = json.loads((directory/"sealed-artifact-inventory.json").read_bytes())
    require(sha(canonical(inventory)) == expected_artifact_inventory_sha256, "sealed_V4d_inventory_pin_changed")
    actual = comparison._inventory(directory); actual.pop("sealed-artifact-inventory.json", None)
    require(actual == inventory, "sealed_V4d_artifacts_changed_or_extra_file")
    NativeCollectionPolicyV4d.from_bytes((directory/"prospective-policy.json").read_bytes(), expected_policy_sha256)
    profile = json.loads((directory/"transport-profile.json").read_bytes())
    require(sha(canonical(profile)) == expected_transport_profile_sha256 and
            profile["transport_module_sha256"] == TRANSPORT_SHA and profile["worker_source_sha256"] == transport.WORKER_SHA256 and
            profile["client_module_sha256"] == CLIENT_MODULE_SHA and profile["client_timer_contract"] == CLIENT_TIMER_CONTRACT and
            profile["client_timer_contract_sha256"] == CLIENT_TIMER_CONTRACT_SHA,
            "independently_pinned_V4d_transport_profile_required")
    result = json.loads((directory/"result.json").read_bytes())
    require(result["status"] == "complete_native_V4d_acquisition_workers_exited_pending_independent_verification" and
            result["transport_profile_sha256"] == expected_transport_profile_sha256 and
            result["comparison_artifact_inventory_sha256"] == expected_comparison_artifact_inventory_sha256 and
            result["native_admission_inventory_sha256"] == expected_admission_inventory_sha256 and
            result["native_profile_sha256"] == expected_native_profile_sha256 and
            result["actual_D_owned_client_exit_verified"] is True,
            "incomplete_V4d_never_full_admitted")
    _verified_worker_exits(directory, profile["actual_workers"])
    _verify_complete_D_client(directory)
    budget = json.loads((directory/"actual-completed-source-budget.json").read_bytes())
    require(budget["actual_source_margin_seconds"] >= NativeCollectionPolicyV4d().minimum_source_tail_margin_seconds and
            0 <= budget["last_poll_and_clock_tail_seconds"] <= NativeCollectionPolicyV4d().reserved_final_poll_and_clock_seconds,
            "independently_pinned_V4d_actual_source_margin_required")
    return comparison.verify_native_development_collection_v4b(directory/"comparison-engine",
        expected_artifact_inventory_sha256=expected_comparison_artifact_inventory_sha256,
        expected_admission_inventory_sha256=expected_admission_inventory_sha256,
        expected_profile_sha256=expected_native_profile_sha256, expected_policy_sha256=COMPARISON_POLICY_SHA)
