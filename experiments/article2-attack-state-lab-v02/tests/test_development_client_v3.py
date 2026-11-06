"""Bounded driver software fixtures: no live HTTP, VM, SSH or external disks.

Genuine V3 app/journal and signed registry back the injected in-process client
transport. Linux process/FD ownership remains an external deployment check.
"""
import copy
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(Path(__file__).resolve().parent))
sys.path.insert(0,str(LAB/"deployment/corporate-services-v3"))
import test_request_response_correlation_v3 as fixtures
import development_client_v3 as driver


class DevelopmentClientV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.CorrelationV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.CorrelationV3Tests.tearDownClass()
    def setUp(self):
        self.source = fixtures.CorrelationV3Tests("runTest");self.source.setUp();self.addCleanup(self.source.doCleanups)
        self.folder = self.source.root/"driver";self.folder.mkdir()
        self.identity = {"boot_id":str(uuid.uuid4()),"pid":123,"start_ticks":12,"executable":"explicit-offline-fixture",
            "executable_sha256":"b"*64,"argv_sha256":"c"*64}
        self.sessions = []
        # The deployed WSGI server queues requests through one application
        # thread. Direct concurrent calls would instead exercise the app's
        # deliberate rejection of an unsupported threaded producer.
        self.http_gate = threading.Lock()
    def reservation(self, mode="single_anonymous_get", **changes):
        value = {"schema_version":3,"kind":driver.KIND,"run_id":str(uuid.uuid4()),"driver_sha256":driver._MODULE_SHA,
            "client_source_sha256":driver.client.source_pins(),"client_enrollment_path":str(self.source.root/"root-enrollment.json"),
            "client_enrollment_raw_sha256":"a"*64,"mode":mode,"requests_per_second":None,"steady_seconds":None,
            "setup_seconds":5.,"drain_seconds":1.,"wall_seconds":7.}
        if mode == "five_browser_block":value.update(requests_per_second=1,steady_seconds=1.,setup_seconds=5.,drain_seconds=1.,wall_seconds=9.)
        value.update(changes);return value
    def session_factory(self, **options):
        outer = self;wrapped = self.source.client_session(**options)
        class Session:
            closed = False
            def __enter__(self):return self
            def __exit__(self,*args):self.close()
            def request(self,*args,**kwargs):
                with outer.http_gate:return wrapped.request(*args,**kwargs)
            def close(self):self.closed = True
        session = Session();session.wrapped = wrapped;outer.sessions.append(session);return session
    def run_case(self, config=None, **options):
        config = self.reservation() if config is None else config
        pins = {"driver_sha256":driver._MODULE_SHA,"reservation_raw_sha256":"d"*64,"client_source_sha256":driver.client.source_pins()}
        result = driver.run_worker_case(config,self.source.enrollment,pins,self.folder,offline_identity=self.identity,
            session_factory=options.pop("session_factory",self.session_factory),password_provider=options.pop("password_provider",lambda _:"fixture-correct"),
            gate_override=options.pop("gate_override",lambda *_:None),**options)
        return config,result
    def test_probe_is_exactly_one_actual_anonymous_GET_without_opening_password(self):
        with patch.object(driver.client,"_own_password",side_effect=AssertionError("probe must not read credentials")):
            config,result = self.run_case(password_provider=None)
        self.assertEqual(result["status"],"completed")
        self.assertEqual(len(self.source.records()),1)
        row = self.source.records()[0]["api_record_v2"]
        self.assertEqual(row["access"]["uri"],"/api/session");self.assertIsNone(row["session_after"]["principal"])
        self.assertEqual(len(self.sessions[0].wrapped.calls),1);self.assertTrue(self.sessions[0].closed)
        metrics = driver.summarize_ledger(self.folder,config)
        self.assertEqual(metrics["phase_counts"]["measurement"]["invoked"],1)
        self.assertEqual(metrics["phase_counts"]["measurement"]["body_complete"],1)
        self.assertEqual(metrics["client_reported_public_SID_count"],1)
        self.assertIsNone(metrics["steady_interval"])
        self.assertFalse(result["whole_session_ownership_proved"])
    def test_one_five_browser_block_preserves_V2_rows_and_separate_driver_provenance(self):
        config,result = self.run_case(self.reservation("five_browser_block"))
        self.assertEqual(result["status"],"completed");self.assertEqual(len(self.sessions),5)
        metrics = driver.summarize_ledger(self.folder,config)
        self.assertEqual(metrics["phase_counts"]["warmup"]["invoked"],15)
        self.assertEqual(metrics["nominal_measurement_slots"],1)
        self.assertEqual(metrics["recorded_measurement_slots"],1)
        self.assertEqual(metrics["steady_interval"]["rates_per_second"]["invoked"],1.)
        self.assertEqual(metrics["client_reported_public_SID_count"],10)
        self.assertTrue(all(session.closed for session in self.sessions))
        metadata = json.loads((self.folder/"producer-v2.json").read_bytes())
        extra = json.loads((self.folder/"driver-worker-v3.json").read_bytes())
        self.assertEqual(metadata["source_sha256"],driver.client.source_pins())
        self.assertEqual(extra["driver_sha256"],driver._MODULE_SHA)
        self.assertTrue(extra["old_client_pins_do_not_attest_new_driver"])
        self.assertNotIn("driver_sha256",metadata["source_sha256"])
        raw = b"\n".join(path.read_bytes() for path in self.folder.iterdir())
        self.assertNotIn(b"fixture-correct",raw)
        self.assertTrue(all(session.wrapped.cookie.encode() not in raw for session in self.sessions))
    def test_twenty_RPS_is_global_and_actual_delivery_is_reconciled(self):
        config,result = self.run_case(self.reservation("five_browser_block",requests_per_second=20))
        self.assertEqual(result["status"],"completed")
        metrics = driver.summarize_ledger(self.folder,config)
        self.assertEqual(metrics["nominal_measurement_slots"],20)
        self.assertEqual(metrics["recorded_measurement_slots"],20)
        invoked = metrics["phase_counts"]["measurement"]["invoked"]
        self.assertGreater(invoked,0);self.assertLessEqual(invoked,20)
        self.assertEqual(metrics["phase_counts"]["measurement"]["body_complete"],invoked)
        self.assertLessEqual(metrics["steady_interval"]["rates_per_second"]["body_complete"],20.)
        # Host scheduling and fsync latency may lower achieved throughput.
        # Every request which actually reached the single-threaded app must
        # still reconcile; skipped slots are not fabricated server records.
        self.assertEqual(len(self.source.records()),15+invoked)
    def test_delayed_body_drain_is_not_reported_as_steady_completion_rate(self):
        def delayed_session():
            session = self.session_factory();request = session.request;calls = 0
            def delayed_request(*args,**kwargs):
                nonlocal calls
                calls += 1;response = request(*args,**kwargs)
                if calls > 3:
                    content = response.iter_content
                    def delayed_content(size):
                        time.sleep(1.1)
                        yield from content(size)
                    response.iter_content = delayed_content
                return response
            session.request = delayed_request;return session
        config,result = self.run_case(self.reservation("five_browser_block"),session_factory=delayed_session)
        self.assertEqual(result["status"],"completed")
        metrics = driver.summarize_ledger(self.folder,config);interval = metrics["steady_interval"]
        self.assertEqual(metrics["phase_counts"]["measurement"]["body_complete"],1)
        self.assertEqual(interval["in_interval_counts"],{"invoked":1,"headers_callback":1,"body_complete":0})
        self.assertEqual(interval["drain_counts_after_finish"]["body_complete"],1)
        self.assertEqual(interval["rates_per_second"]["body_complete"],0.)
        self.assertTrue(interval["cohort_totals_are_separate"])
    def test_probe_body_failure_retains_headers_not_whole_session_or_secrets(self):
        config,result = self.run_case(session_factory=lambda:self.session_factory(body_failure=True))
        self.assertEqual(result["status"],"failed")
        metrics = driver.summarize_ledger(self.folder,config)["phase_counts"]["measurement"]
        self.assertEqual(metrics["headers_callback"],1);self.assertEqual(metrics["body_complete"],0)
        self.assertEqual(metrics["transport_failures"],1)
        raw = b"\n".join(path.read_bytes() for path in self.folder.iterdir())
        self.assertNotIn(b"synthetic-cookie-secret",raw);self.assertNotIn(b"password-body-must-not-be-saved",raw)
    def test_setup_deadline_failure_keeps_all_warmup_without_fake_steady_slots(self):
        def late_gate(*_):time.sleep(1.05)
        config,result = self.run_case(self.reservation("five_browser_block",setup_seconds=1.),gate_override=late_gate)
        self.assertEqual(result["status"],"failed");self.assertEqual(result["error"]["reason"],"setup_deadline_exceeded")
        metrics = driver.summarize_ledger(self.folder,config)
        self.assertEqual(metrics["phase_counts"]["warmup"]["invoked"],15)
        self.assertEqual(metrics["unrecorded_planned_slots"],1);self.assertIsNone(metrics["steady_interval"])
    def test_invalid_or_implicit_driver_mode_and_unbounded_values_never_reach_transport(self):
        cases = [{"mode":"default"},{"driver_sha256":"0"*64},{"mode":"five_browser_block","requests_per_second":20,"steady_seconds":600.},
                 {"wall_seconds":600.},{"mode":"five_browser_block","requests_per_second":100,"steady_seconds":1.}]
        for change in cases:
            with self.subTest(change=change),self.assertRaises(driver.DriverError):driver.validate_reservation(self.reservation(**change))
        self.assertEqual(self.source.records(),[])
    def test_source_only_client_pin_does_not_authorize_new_wrapper(self):
        config = self.reservation();config["driver_sha256"] = driver.client.source_pins()["client"]
        with self.assertRaisesRegex(driver.DriverError,"driver_dependency_pins"):
            driver.validate_reservation(config)
    def test_partial_finished_prefix_is_retained_and_never_full_ownership(self):
        config,result = self.run_case()
        path = self.folder/"requests-v2.jsonl"
        with path.open("ab") as stream:stream.write(b'{"partial-source-row":')
        raw = path.read_bytes();metrics = driver.summarize_ledger(self.folder,config)
        self.assertTrue(metrics["partial_tail"]);self.assertEqual(metrics["complete_rows"],1)
        self.assertEqual(path.read_bytes(),raw);self.assertTrue(metrics["prefix_does_not_establish_whole_session_ownership"])
    def test_changed_private_ledger_chain_refuses_summary_instead_of_zero(self):
        config,_ = self.run_case();path = self.folder/"requests-v2.jsonl"
        row = json.loads(path.read_bytes());row["previous_sha256"] = "0"*64;path.write_bytes(driver.canonical(row)+b"\n")
        with self.assertRaisesRegex(driver.DriverError,"chain_invalid"):driver.summarize_ledger(self.folder,config)
    def sleeping_process(self):
        command = [sys.executable,"-B","-c","import time;time.sleep(60)"]
        options = {"stdin":subprocess.DEVNULL,"stdout":subprocess.DEVNULL,"stderr":subprocess.DEVNULL}
        if os.name == "posix":options["start_new_session"] = True
        process = subprocess.Popen(command,**options)
        self.addCleanup(lambda:driver._stop_worker(process) if process.poll() is None else None)
        return process
    def test_supervisor_reaps_own_stuck_worker_without_declared_success(self):
        process = self.sleeping_process()
        config = self.reservation(setup_seconds=.2,wall_seconds=.5)
        result = driver.wait_bounded_worker(process,self.folder,config)
        self.assertEqual(result["reason"],"setup_deadline_exceeded")
        self.assertTrue(result["worker_exited"]);self.assertTrue(result["worker_group_cleanup_confirmed"])
        self.assertIsNotNone(process.poll())
        self.assertFalse(driver.summarize_ledger(self.folder,config)["available"])
    def test_supervisor_enforces_post_gate_drain_bound_independently_of_setup_budget(self):
        control = driver.Control(self.folder/"worker-control-v3.jsonl")
        with patch("time.monotonic_ns",return_value=time.monotonic_ns()-10_000_000_000):control.emit("acquisition_gate_released")
        control.close();process = self.sleeping_process()
        config = self.reservation("five_browser_block",setup_seconds=30.,drain_seconds=.5,wall_seconds=40.)
        result = driver.wait_bounded_worker(process,self.folder,config)
        self.assertEqual(result["reason"],"steady_or_drain_deadline_exceeded");self.assertTrue(result["worker_exited"])
    def test_already_exited_worker_cannot_hide_overall_deadline_overrun(self):
        process = subprocess.Popen([sys.executable,"-B","-c","pass"],start_new_session=os.name == "posix")
        process.wait(timeout=5.)
        result = driver.wait_bounded_worker(process,self.folder,self.reservation(),started_monotonic=time.monotonic()-20.)
        self.assertEqual(result["reason"],"overall_deadline_exceeded")
        self.assertTrue(result["worker_exited"]);self.assertTrue(result["worker_group_cleanup_confirmed"])
    def test_worker_refuses_background_thread_even_after_request_ledger_closed(self):
        released = threading.Event();leaked = []
        def leaking_session():
            session = self.session_factory();thread = threading.Thread(target=released.wait,daemon=True)
            thread.start();leaked.append(thread);return session
        try:
            _,result = self.run_case(session_factory=leaking_session)
            self.assertEqual(result["status"],"failed")
            self.assertEqual(result["error"]["reason"],"background_threads_remain")
            self.assertFalse(result["whole_session_ownership_proved"])
        finally:
            released.set()
            for thread in leaked:thread.join(timeout=1.)
    def test_parent_death_guard_installs_SIGKILL_and_rechecks_actual_parent(self):
        calls = []
        def fake_prctl(operation,argument,*_):
            calls.append(operation)
            if operation == 2:ctypes.cast(argument,ctypes.POINTER(ctypes.c_int)).contents.value = 9
            else:self.assertEqual(argument,9)
            return 0
        with patch.object(driver,"_linux_prctl",return_value=fake_prctl),patch.object(driver.os,"getppid",return_value=123):
            driver._arm_parent_death_guard(123)
        self.assertEqual(calls,[1,2])
    def test_parent_loss_during_guard_install_refuses_before_client_action(self):
        def fake_prctl(operation,argument,*_):
            if operation == 2:ctypes.cast(argument,ctypes.POINTER(ctypes.c_int)).contents.value = 9
            return 0
        with patch.object(driver,"_linux_prctl",return_value=fake_prctl),patch.object(driver.os,"getppid",side_effect=[123,1]):
            with self.assertRaisesRegex(driver.DriverError,"supervisor_died_during_guard_install"):
                driver._arm_parent_death_guard(123)
        self.assertEqual(self.source.records(),[])
    def test_live_input_loader_rejects_non_Linux_before_reading_config_or_sending_data(self):
        with patch.object(driver.os,"name","nt"),patch.object(driver.client,"_protected",side_effect=AssertionError("must not read")):
            with self.assertRaisesRegex(driver.DriverError,"Linux_UID1000"):driver.load_root_inputs(self.source.root/"missing.json")


if __name__ == "__main__":unittest.main()
