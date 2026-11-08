"""Offline comparison-engine/transport-boundary fixtures, never real captures."""
from dataclasses import asdict, replace
import importlib.util
import json
from pathlib import Path
import sys
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB/"deployment/eve-ng-operator"))
import native_development_collection_v4d as adapter
from native_clock_channel_v4 import canonical, durable_write, sha

spec = importlib.util.spec_from_file_location("V4d_comparison_signed_test_fixtures", LAB/"tests/test_native_development_collection_v4b.py")
fixture = importlib.util.module_from_spec(spec); spec.loader.exec_module(fixture)
comparison = fixture.collection


class NativeV4dAdapterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixture.NativeCollectionV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixture.NativeCollectionV4Tests.tearDownClass()

    def setUp(self):
        self.f = fixture.NativeCollectionV4Tests("runTest"); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.policy_raw = canonical(asdict(adapter.NativeCollectionPolicyV4d()))+b"\n"
        self.workers, self.fail_close = {}, None
        self.config = adapter.NativeCollectionConfigV4d(self.f.config.run_id, self.f.config.component_id,
            self.f.config.reference_clock_id, self.f.config.expected_host_key_fingerprints)
        start = self.f.controller.start
        def actual_launch():
            self.f.controller.started = True
            launch = self.f.timer.perf()
            return dict(start(), launch_reference_epoch=launch,
                timer_contract=adapter.CLIENT_TIMER_CONTRACT,
                timer_contract_sha256=adapter.CLIENT_TIMER_CONTRACT_SHA,
                barrier_start_reference_interval_lower_epoch=launch,
                barrier_start_reference_interval_upper_epoch=self.f.timer.perf(),
                native_phase_times_monotonic_ns={"preparation":self.f.timer.wall(), "barrier":self.f.timer.wall()})
        self.f.controller.start = actual_launch
        release = self.f.controller.release
        self.f.controller.released = 0
        def actual_release(ready):
            value = release(ready)
            return value
        self.f.controller.release = actual_release
        finish = self.f.controller.finish
        def actual_finish():
            value = finish(); active = bool(self.f.controller.released)
            result = dict(value, complete=active, activity_started=active, activity_complete=active,
                owned_exit_verified=True, exit_code=0 if active else 3,
                client_group_exit_metadata={"owned_group_members":[]})
            self.f.controller.last_outcome = result
            return result
        self.f.controller.finish = actual_finish

    def worker_class(self):
        f, owner = self.f, self
        class ConstructedWorker:
            def __init__(self, connection, asset, boot, directory, reference_clock_id, **kwargs):
                self.directory = Path(directory); self.directory.mkdir()
                self.connection, self.asset, self.reference_clock_id = connection, asset, reference_clock_id
                self.sequence, self.closed, self.failed = 0, False, False
                self.worker = {"worker_nonce":"fixture-"+asset, "asset_id":asset, "boot_id":boot,
                    "pid":700, "start_ticks":900, "uid":0,
                    "worker_source_sha256":adapter.transport.WORKER_SHA256,
                    "worker_argv_sha256":"a"*64}
                durable_write(self.directory/"worker-ready-first-receipt.json", canonical({
                    "reference_before_epoch":f.timer.perf(), "constructed_fixture_only":True})+b"\n")
                owner.workers[asset] = self; f.timer.sleep(.02)
            def collect(self, query, *, output_directory):
                self.sequence += 1
                return f.poll(query, self.connection, reference_clock_id=self.reference_clock_id,
                    expected_host_key_fingerprint=f.config.expected_host_key_fingerprints[self.asset],
                    output_directory=output_directory)
            def close(self):
                self.closed = True
                if owner.fail_close == self.asset:
                    self.failed = True
                    raise ValueError("constructed_owned_worker_exit_unresolved")
                durable_write(self.directory/"worker-exit.json", canonical({
                    "kind":"actual_persistent_root_SSH_worker_exit_v4c", "worker":self.worker,
                    "actual_SSH_exit_code":0, "stdout_suffix_bytes":0, "stderr_bytes":0,
                    "queries":self.sequence})+b"\n")
        return ConstructedWorker

    def collect(self):
        with patch.object(adapter, "_comparison_module", return_value=comparison), \
                patch.object(comparison, "_validate_connections"), \
                patch.object(comparison, "actual_baseline", self.f.baseline), \
                patch.object(adapter.transport, "PersistentNativeRootV4c", self.worker_class()):
            return adapter.collect_native_development_v4d(self.f.source,
                expected_source_sha256=sha(self.f.source_raw), connections=self.f.connections,
                config=self.config, policy_raw=self.policy_raw, expected_policy_sha256=sha(self.policy_raw),
                output_directory=self.f.root/"V4d", client_controller=self.f.controller,
                wall_ns=self.f.timer.wall, perf_ns=self.f.timer.wall,
                perf_counter=self.f.timer.perf, sleep=self.f.timer.sleep)

    def verify(self, result):
        with patch.object(adapter, "_comparison_module", return_value=comparison):
            return adapter.verify_native_development_collection_v4d(result.directory,
                expected_artifact_inventory_sha256=result.artifact_inventory_sha256,
                expected_transport_profile_sha256=result.transport_profile_sha256,
                expected_comparison_artifact_inventory_sha256=result.comparison_artifact_inventory_sha256,
                expected_admission_inventory_sha256=result.admission_inventory_sha256,
                expected_native_profile_sha256=result.native_profile_sha256,
                expected_policy_sha256=sha(self.policy_raw))

    def test_new_policy_keeps_comparison_schedule_source_caps_and_real_budget_margins(self):
        policy = adapter.NativeCollectionPolicyV4d.from_bytes(self.policy_raw, sha(self.policy_raw))
        self.assertEqual((policy.poll_count, policy.poll_period_seconds, policy.clock_capsules_per_asset), (12,4.,13))
        self.assertEqual((policy.source_epoch_max_seconds, policy.worker_external_timeout_seconds), (60,90))
        self.assertEqual(policy.maximum_setup_to_first_poll_seconds+44+
            policy.reserved_final_poll_and_clock_seconds+policy.minimum_source_tail_margin_seconds,60)
        self.assertEqual(policy.maximum_worker_age_at_source_origin_seconds+60+
            2*policy.worker_close_budget_seconds+policy.minimum_worker_tail_margin_seconds,90)
        with self.assertRaisesRegex(ValueError,"new_policy"):
            replace(policy, source_epoch_max_seconds=61).validate()
        old_raw = (adapter.HERE/"native_development_collection_policy_v4b.json").read_bytes()
        with self.assertRaisesRegex(ValueError,"closed_V4d"):
            adapter.NativeCollectionPolicyV4d.from_bytes(old_raw, sha(old_raw))

    def test_full_typed_replay_requires_actual_worker_exits_and_keeps_B_module_scope_unchanged(self):
        old_collector = comparison._collector
        result = self.collect()
        if result.status == "HOLD": self.fail((result.directory/"result.json").read_text())
        self.assertIs(comparison._collector, old_collector)
        self.assertEqual(self.f.calls,{"DMZ":12,"INTERNAL":12})
        self.assertTrue(all(w.closed and not w.failed for w in self.workers.values()))
        batch = self.verify(result)
        self.assertIs(type(batch), fixture.evidence.VerifiedNativeV3Series)
        self.assertFalse(batch.authorized_record()["pending"])
        self.assertEqual(self.f.controller.released,1)
        profile = json.loads((result.directory/"transport-profile.json").read_bytes())
        native = json.loads((result.directory/"comparison-engine/series/profile.json").read_bytes())
        self.assertLessEqual(profile["prepared_reference_epoch"],
            native["native_delegated_admission_v3"]["run_origin_epoch"])

    def test_inner_full_capture_cannot_be_admitted_if_worker_exit_is_unresolved(self):
        self.fail_close = "INTERNAL"
        result = self.collect(); self.assertEqual(result.status,"HOLD")
        self.assertEqual(self.f.calls,{"DMZ":12,"INTERNAL":12})
        inner = json.loads((result.directory/"comparison-engine/result.json").read_bytes())
        self.assertTrue(inner["status"].startswith("complete_native_V4b"))
        with self.assertRaisesRegex(ValueError,"incomplete_V4d"):
            self.verify(result)

    def test_actual_setup_over_budget_never_queries_worker_or_releases_client(self):
        original = self.f.baseline
        def slow(*args, **kwargs):
            value = original(*args, **kwargs)
            if args[1]["asset_id"] == "DMZ": self.f.timer.sleep(11)
            return value
        self.f.baseline = slow
        result = self.collect(); self.assertEqual(result.status,"HOLD")
        self.assertEqual(self.f.calls,{"DMZ":0,"INTERNAL":0})
        self.assertEqual(self.f.controller.released,0)
        self.assertTrue((result.directory/"actual-first-poll-budget-DMZ.json").is_file())

    def test_READY_with_millisecond_horizon_slack_is_rejected_before_control_send(self):
        root = self.f.root/"client-budget"; root.mkdir()
        guarded = adapter._BudgetedClient(self.f.controller, adapter.NativeCollectionPolicyV4d(), root, self.f.timer.wall)
        guarded.start(); now=self.f.timer.perf()
        ready={"last_scheduled_capture_epoch":now+30.0067}
        with self.assertRaisesRegex(ValueError,"slack_insufficient"):
            guarded.release(ready)
        self.assertEqual(self.f.controller.released,0)
        value=json.loads((root/"actual-READY-release-budget.json").read_bytes())
        self.assertEqual(value["required_capture_seconds"],35.)

    def test_six_seconds_before_READY_preserves_new20s_barrier_budget(self):
        root = self.f.root/"D-barrier-budget"; root.mkdir()
        guarded = adapter._BudgetedClient(self.f.controller, adapter.NativeCollectionPolicyV4d(), root, self.f.timer.wall)
        guarded.start(); self.f.timer.sleep(6)
        ready = {"last_scheduled_capture_epoch":self.f.timer.perf()+40,
            "run_id":self.config.run_id,"component_id":self.config.component_id}
        guarded.release(ready)
        value=json.loads((root/"actual-READY-release-budget.json").read_bytes())
        self.assertEqual(value["actual_client_barrier_remaining_seconds"],14.)
        self.assertEqual(self.f.controller.released,1)

    def test_same_phase_runtime_six_second_wait_preserves25_activity_and_genuine_series(self):
        # Execute the actual wrapper's phase engine with explicit software
        # signal/clock doubles. Real SIGALRM interruption is separately tested
        # on POSIX by the client tests; this does not claim Linux host evidence.
        import native_development_client_v4d as client
        scope={};exec(compile(client.PHASE_RUNTIME_SOURCE,"<actual-D-phase-runtime-software-fixture>","exec"),scope)
        now=[1_000_000_000]
        class SignalFixture:
            SIGALRM=14;ITIMER_REAL=0
            def __init__(self):self.deadline=None;self.handler=None
            def getitimer(self,_):return (0. if self.deadline is None else max(0.,(self.deadline-now[0])/1e9),0.)
            def setitimer(self,_,seconds):self.deadline=None if seconds==0 else now[0]+round(seconds*1e9)
            def getsignal(self,_):return self.handler
            def signal(self,_,handler):self.handler=handler
        signals=SignalFixture();scope['signal']=signals
        scope['time']=SimpleNamespace(monotonic_ns=lambda:now[0])
        remaining=[]
        def wait():now[0]+=6_000_000_000;return True
        def activity():remaining.append(signals.getitimer(signals.ITIMER_REAL)[0]);return []
        actual=scope['run_owned_phases'](client.TIMER_CONTRACT,lambda _: {},wait,activity,lambda *_:None)
        self.assertEqual(actual['status'],'completed')
        phases=actual['phase_times_monotonic_ns']
        self.assertEqual(phases['barrier_finished_monotonic_ns']-phases['barrier_started_monotonic_ns'],6_000_000_000)
        self.assertEqual(phases['activity_deadline_monotonic_ns']-phases['activity_started_monotonic_ns'],25_000_000_000)
        self.assertEqual(remaining,[25.])
        result=self.collect()
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())
        self.assertIs(type(self.verify(result)),fixture.evidence.VerifiedNativeV3Series)

    def test_preSTART_refusal_drains_existing_single_ABORT_and_proves_owned_exit(self):
        root=self.f.root/"cleanup";inner=root/"comparison-engine";inner.mkdir(parents=True)
        guarded=adapter._BudgetedClient(self.f.controller,adapter.NativeCollectionPolicyV4d(),root,self.f.timer.wall)
        guarded.start()
        self.f.controller.abort_barrier()
        (inner/"client-owned-abort.json").write_bytes(b'{}\n')
        (inner/"attempt-accounting.json").write_bytes(canonical({"release_control_pending":False})+b'\n')
        self.assertTrue(adapter._finish_owned_after_engine_HOLD(root,guarded))
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(1,1))
        actual=json.loads((root/"actual-D-owned-client-outcome-after-HOLD.json").read_bytes())
        self.assertTrue(actual["owned_exit_verified"])
        self.assertFalse(actual["activity_started"])

    def test_pending_release_prevents_parallel_ABORT_or_finish(self):
        root=self.f.root/"pending";inner=root/"comparison-engine";inner.mkdir(parents=True)
        guarded=adapter._BudgetedClient(self.f.controller,adapter.NativeCollectionPolicyV4d(),root,self.f.timer.wall)
        guarded.start()
        (inner/"attempt-accounting.json").write_bytes(canonical({"release_control_pending":True})+b'\n')
        with self.assertRaisesRegex(ValueError,"pending_no_parallel"):
            adapter._finish_owned_after_engine_HOLD(root,guarded)
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(0,0))

    def test_start_already_proved_preparation_failure_exit_never_finishes_twice(self):
        root=self.f.root/"prepared-failure";inner=root/"comparison-engine";inner.mkdir(parents=True)
        guarded=adapter._BudgetedClient(self.f.controller,adapter.NativeCollectionPolicyV4d(),root,self.f.timer.wall)
        guarded.start();self.f.controller.finish()
        (inner/"attempt-accounting.json").write_bytes(canonical({"release_control_pending":False})+b'\n')
        self.assertTrue(adapter._finish_owned_after_engine_HOLD(root,guarded))
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(0,1))
        self.assertFalse(guarded.finish_started)

    def test_started_client_missing_accounting_never_claims_owned_exit(self):
        root=self.f.root/"missing-accounting";root.mkdir()
        guarded=adapter._BudgetedClient(self.f.controller,adapter.NativeCollectionPolicyV4d(),root,self.f.timer.wall)
        guarded.start()
        with self.assertRaisesRegex(ValueError,"missing_accounting_exit_unresolved"):
            adapter._finish_owned_after_engine_HOLD(root,guarded)
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(0,0))

    def test_start_attempt_exception_does_not_become_proven_not_started(self):
        root=self.f.root/"uncertain-start";inner=root/"comparison-engine";inner.mkdir(parents=True)
        guarded=adapter._BudgetedClient(self.f.controller,adapter.NativeCollectionPolicyV4d(),root,self.f.timer.wall)
        def uncertain():raise OSError("constructed_send_failure_with_unknown_remote_acceptance")
        self.f.controller.start=uncertain
        with self.assertRaises(OSError):guarded.start()
        (inner/"attempt-accounting.json").write_bytes(canonical({"release_control_pending":False})+b'\n')
        with self.assertRaisesRegex(ValueError,"without_owned_identity_remains_unresolved"):
            adapter._finish_owned_after_engine_HOLD(root,guarded)
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(0,0))

    def test_final_poll_without_next_cadence_slot_still_must_preserve_reserved_margin(self):
        # The two assets share one virtual clock. Advancing it inside one
        # reader could land inside the other asset's clock query and trigger
        # the .25s clock-quality guard before reaching the final-tail check.
        # Complete BOTH final clock capsules first, then add only the intended
        # return/retention tail, while the final poll is still in progress.
        original = comparison.ActualClockChannel.capsule
        DMZ_final_clock_complete = Event()
        def slow_final_clock_return(channel):
            value = original(channel)
            if len(channel.capsules) == adapter.NativeCollectionPolicyV4d().clock_capsules_per_asset:
                if channel.asset == "DMZ":
                    DMZ_final_clock_complete.set()
                else:
                    self.assertTrue(DMZ_final_clock_complete.wait(5), "DMZ final clock did not complete")
                    self.f.timer.sleep(3.6)
            return value
        with patch.object(comparison.ActualClockChannel, "capsule", slow_final_clock_return):
            result = self.collect()
        self.assertEqual(result.status,"HOLD")
        self.assertEqual(self.f.calls,{"DMZ":12,"INTERNAL":12})
        inner=json.loads((result.directory/"comparison-engine/result.json").read_bytes())
        self.assertTrue(inner["status"].startswith("complete_native_V4b"), inner["failure"])
        self.assertIsNone(inner["failure"])
        outer=json.loads((result.directory/"result.json").read_bytes())
        self.assertEqual(outer["failure"]["reason"], "actual_final_native_poll_or_clock_consumed_reserved_source_margin")
        final=json.loads((result.directory/"actual-completed-source-budget.json").read_bytes())
        self.assertGreater(final["last_poll_and_clock_tail_seconds"],3.5)

    def test_outer_seal_rejects_extra_file_and_exit_proof_mutation(self):
        result=self.collect()
        if result.status=="HOLD":self.fail((result.directory/"result.json").read_text())
        (result.directory/"worker-INTERNAL/worker-exit.json").write_bytes(b'{}\n')
        with self.assertRaisesRegex(ValueError,"artifacts_changed"):
            self.verify(result)


if __name__ == "__main__": unittest.main()
