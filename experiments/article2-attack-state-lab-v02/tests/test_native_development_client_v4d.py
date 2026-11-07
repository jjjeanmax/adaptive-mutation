"""Owned wrapper software tests. No real host, key, source or network calls."""
import ast
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import shlex
import signal
import sys
import time
import unittest
import zlib

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "deployment/eve-ng-operator"))
import native_development_client_v4d as client


class Channel:
    def __init__(self): self.frames = []
    def sendall(self, raw): self.frames.append(raw)


class Console:
    def __init__(self, owner):
        self.owner = owner; self.group = []; self.finished = None; self.mutate_ready = None
    def read_until(self, parser, timeout):
        if self.finished is not None:
            code, value = self.finished
            return parser(json.dumps(value) + "\n" + self.owner.end_marker + ":" + str(code) + "\n")
        r = self.owner.reservation
        self.ready = {"kind": "native_V4d_private_client_ready", "nonce": self.owner.nonce,
            "uid": 1000, "boot_id": self.owner.boot, "source_sha256": client.PINS,
            "actor_id": r.actor_id, "principal": r.principal, "certificate_DER_sha256": r.certificate_DER_sha256,
            "pid": 123, "start_ticks": 456, "process_group_id": 120,
            "executable_sha256": "a" * 64, "argv_sha256": "b" * 64,
            "timer_contract": dict(client.TIMER_CONTRACT), "timer_contract_sha256": client.TIMER_CONTRACT_SHA256,
            "native_phase_times_monotonic_ns": {"preparation_started_monotonic_ns": 1_000_000_000,
                "preparation_finished_monotonic_ns": 1_100_000_000, "barrier_started_monotonic_ns": 1_200_000_000,
                "barrier_deadline_monotonic_ns": 21_200_000_000}}
        if self.mutate_ready: self.mutate_ready(self.ready)
        return parser(json.dumps(self.ready) + "\n")
    def _fixed_frame(self, command): return {"owned_group_members": self.group}


class ClientV4dTests(unittest.TestCase):
    def reservation(self):
        return client.NativeClientReservationV4d("actor-opaque-1", "u" + "a" * 24,
            "c" * 64, "d" * 64, "run-opaque-1", "DEV-opaque-1", "e" * 64,
            actions=("inventory", "inventory", "remote_inventory", "remote_inventory",
                     "remote_read_fixture", "remote_read_fixture"), interval_seconds=2.02)

    def controller(self):
        v = client.NativeDevelopmentClientV4d.__new__(client.NativeDevelopmentClientV4d)
        v.reservation = self.reservation(); v.boot = "fixture-boot"; v.now = 100.0
        v.wall_ns = lambda: int(v.now * 1e9); v.perf_ns = time.perf_counter_ns
        v.same_process = lambda: None; v.channel = Channel(); v.console = Console(v)
        v.started = v.finished = v.released = False
        v.nonce = v.client_pid = v.client_start_ticks = v.client_pgid = None
        return v

    def ready(self, v):
        r = v.reservation
        return {"kind": "NATIVE_DEVELOPMENT_V4_READY", "run_id": r.run_id,
            "component_id": r.component_id, "source_receipt_sha256": r.source_receipt_sha256,
            "client_wall_seconds": 25, "last_scheduled_capture_epoch": v.now + 48}

    def report(self, v, *, status="completed", started=True):
        return {"kind": "native_V4d_private_client_finished", "nonce": v.nonce,
            "timer_contract": dict(client.TIMER_CONTRACT), "timer_contract_sha256": client.TIMER_CONTRACT_SHA256,
            "control_identity": v.console.ready, "status": status, "activity_started": started,
            "activity_complete": status == "completed", "records": [
                {"operation": op, "result": "success"} for op in ("open_session", *v.reservation.actions)]
                if status == "completed" else []}

    def test_original_module_bytes_and_timer_formula_are_preserved(self):
        original = LAB / "deployment/eve-ng-operator/native_development_client_v4.py"
        self.assertEqual(hashlib.sha256(original.read_bytes()).hexdigest(), client.BASE_SHA)
        c = client.TIMER_CONTRACT
        self.assertEqual(c["preparation_seconds"] + c["waiting_barrier_seconds"] +
            c["activity_seconds_after_validated_START"] + c["planned_bootstrap_cleanup_reserve_seconds"], 55)
        self.assertEqual(c["external_soft_timeout_seconds"] + c["external_kill_grace_seconds"], 57)
        self.assertEqual(client.TIMER_CONTRACT_SHA256, hashlib.sha256(client.canonical(c)).hexdigest())

    def test_real_wrapper_uses_shared_enforced_timer_source_and_fixed_native_body(self):
        v = self.controller(); result = v.start(); frame = v.channel.frames[0]
        self.assertTrue(all(len(line) <= 3500 for line in frame.splitlines()))
        self.assertLessEqual(len(frame), 16384)
        self.assertIn(b"--kill-after=2 55s", frame)
        token = next(x for x in shlex.split(frame.decode()) if x.startswith("import base64,zlib;exec"))
        parsed = ast.parse(token); call = next(n for n in ast.walk(parsed) if isinstance(n, ast.Call) and
            isinstance(n.func, ast.Attribute) and n.func.attr == "b64decode")
        program = zlib.decompress(base64.b64decode(ast.literal_eval(call.args[0]))).decode()
        compile(program, "<actual-public-wrapper-fixture>", "exec")
        self.assertIn(client.PHASE_RUNTIME_SOURCE, program)
        self.assertEqual(program.count("native_client_v3.run("), 1)
        self.assertEqual(program.count("timeout=remaining()"), 2)
        self.assertIn("check.load_cert_chain", program)
        self.assertNotIn("BEGIN PRIVATE KEY", program)
        self.assertNotIn("client.key').read_bytes", program)
        self.assertEqual(result["timer_contract"], client.TIMER_CONTRACT)
        self.assertEqual(result["barrier_start_reference_interval_lower_epoch"], 100)
        self.assertEqual(result["barrier_start_reference_interval_upper_epoch"], 100)

    def test_six_second_wait_leaves_fourteen_conservative_barrier_seconds(self):
        v = self.controller(); v.start(); v.now = 106
        self.assertEqual(v._barrier_remaining(), 14)
        v.release(self.ready(v))
        self.assertEqual(v.channel.frames[-1], ("START " + v.nonce + "\n").encode())
        self.assertEqual(client.TIMER_CONTRACT["activity_seconds_after_validated_START"], 25)
        with self.assertRaises(ValueError): v.release(self.ready(v))

    def test_ready_mismatch_or_expired_barrier_sends_no_START(self):
        v = self.controller(); v.start(); before = len(v.channel.frames)
        for key, other in (("run_id", "foreign"), ("source_receipt_sha256", "f" * 64),
                           ("component_id", "other"), ("kind", "not-proof")):
            ready = self.ready(v); ready[key] = other
            with self.subTest(key=key), self.assertRaises(ValueError): v.release(ready)
            self.assertEqual(len(v.channel.frames), before)
        v.now = 115
        with self.assertRaisesRegex(ValueError, "margin_insufficient"): v.release(self.ready(v))
        self.assertEqual(v.channel.frames[-1], ("ABORT " + v.nonce + "\n").encode())
        v.abort_barrier(); self.assertEqual(len(v.channel.frames), before + 1)

    def test_rejected_attested_phase_contract_aborts_only_the_waiting_owned_nonce(self):
        v = self.controller()
        def corrupt(value): value["native_phase_times_monotonic_ns"]["barrier_deadline_monotonic_ns"] += 1
        v.console.mutate_ready = corrupt
        with self.assertRaisesRegex(ValueError, "actual_phase_contract_invalid"): v.start()
        self.assertEqual(v.channel.frames[-1], ("ABORT " + v.nonce + "\n").encode())
        self.assertFalse(any(x.startswith(b"START ") for x in v.channel.frames))

    def test_unknown_preREADY_state_never_sends_a_token_to_a_shell(self):
        v = self.controller(); v.started = True; v.barrier_open = False; v.abort_sent = False
        result = v.abort_barrier()
        self.assertEqual(v.channel.frames, [])
        self.assertTrue(result["actual_owned_exit_still_requires_finish"])

    def test_post_lifecycle_check_rechecks_actual_remaining_before_START(self):
        v = self.controller(); v.start(); v.now = 112
        v.same_process = lambda: setattr(v, "now", 120)
        with self.assertRaisesRegex(ValueError, "final_START_margin"): v.release(self.ready(v))
        self.assertFalse(any(x.startswith(b"START ") for x in v.channel.frames))

    def test_backward_wall_step_cannot_extend_native_deadline_or_send_token_to_shell(self):
        v = self.controller(); v.start(); before = len(v.channel.frames)
        v.launch_monotonic = time.monotonic() - 21
        v.now = 99  # Reference wall moved back; the monotonic lower bound wins.
        self.assertLess(v._barrier_remaining(), 0)
        with self.assertRaisesRegex(ValueError, "initial_barrier_margin_insufficient"):
            v.release(self.ready(v))
        v.abort_barrier()
        self.assertEqual(len(v.channel.frames), before)
        self.assertFalse(v.released)

    def test_ABORT_footer_proves_owned_exit_but_is_not_activity_success(self):
        v = self.controller(); v.start(); v.abort_barrier()
        v.console.finished = (3, self.report(v, status="aborted", started=False))
        result = v.finish()
        self.assertTrue(result["owned_exit_verified"])
        self.assertFalse(result["complete"]); self.assertFalse(result["activity_started"])
        self.assertEqual(result["client_group_exit_metadata"], {"owned_group_members": []})
        self.assertIs(v.last_outcome, result)

    def test_early_preparation_failure_keeps_verified_exit_without_double_finish(self):
        v = self.controller()
        def early(parser, timeout):
            identity = {"nonce": v.nonce, "uid": 1000, "boot_id": v.boot,
                "actor_id": v.reservation.actor_id, "principal": v.reservation.principal,
                "pid": 123, "start_ticks": 456,
                "process_group_id": 120}
            report = {"kind": "native_V4d_private_client_finished", "nonce": v.nonce,
                "timer_contract": dict(client.TIMER_CONTRACT), "timer_contract_sha256": client.TIMER_CONTRACT_SHA256,
                "control_identity": identity, "status": "timeout", "phase": "preparation",
                "activity_started": False, "activity_complete": False, "records": []}
            return parser(json.dumps(report) + "\n" + v.end_marker + ":124\n")
        v.console.read_until = early
        with self.assertRaisesRegex(ValueError, "ended_before_READY"): v.start()
        self.assertTrue(v.finished); self.assertTrue(v.last_outcome["owned_exit_verified"])
        self.assertFalse(v.last_outcome["activity_started"])
        self.assertFalse(v.last_outcome["complete"])
        self.assertEqual(len(v.channel.frames), 1)
        with self.assertRaisesRegex(ValueError, "finish_lifecycle_invalid"): v.finish()

    def test_completed_claim_without_owned_START_is_never_activity_success(self):
        v = self.controller(); v.start()
        v.console.finished = (0, self.report(v))
        out = v.finish()
        self.assertTrue(out["owned_exit_verified"])
        self.assertFalse(out["complete"]); self.assertFalse(out["activity_complete"])

    def test_actual_group_member_blocks_exit_and_full_success(self):
        v = self.controller(); v.start(); v.release(self.ready(v))
        v.console.finished = (0, self.report(v)); v.console.group = [{"pid": 124, "start_ticks": 457}]
        with self.assertRaisesRegex(ValueError, "owned_group_exit_unresolved"): v.finish()
        self.assertFalse(v.finished)
        v.console.group = []; self.assertTrue(v.finish()["complete"])

    def test_forged_final_nonce_or_owned_identity_is_rejected(self):
        v = self.controller(); v.start(); report = self.report(v); report["nonce"] = "foreign"
        v.console.finished = (0, report)
        with self.assertRaisesRegex(ValueError, "final_report_not_bound"): v.finish()
        v = self.controller(); v.start(); report = self.report(v); report["control_identity"] = dict(report["control_identity"], pid=999)
        v.console.finished = (0, report)
        with self.assertRaisesRegex(ValueError, "identity_graft"): v.finish()

    def test_original_sixty_second_clock_span_is_not_extended(self):
        samples = []
        for point in (0, 1, 60, 61):
            samples.append({"accepted": True, "reference_before_epoch": 100 + point,
                "reference_after_epoch": 100 + point + .1, "qpc_duration_ns": 100000000,
                "native": {"native_epoch": 90 + point, "native_monotonic_ns": (point + 1) * 1000000000, "boot_id": "boot"},
                "qemu_binding": {"pid": 123, "start_ticks": 456}})
        with self.assertRaisesRegex(ValueError, "60s_exceeded"):
            client.base.client_clock_support_v4(samples, "fixture-clock")


POSIX_TIMERS = all(hasattr(signal, n) for n in ("SIGALRM", "ITIMER_REAL", "setitimer", "getitimer"))


class ActualNativeTimerTests(unittest.TestCase):
    def runtime(self):
        scope = {}; exec(compile(client.PHASE_RUNTIME_SOURCE, "<actual-native-phase-runtime>", "exec"), scope)
        return scope

    @unittest.skipIf(POSIX_TIMERS, "Non-POSIX refusal test")
    def test_unsupported_platform_refuses_before_preparation_or_network(self):
        r = self.runtime(); calls = []
        with self.assertRaisesRegex(RuntimeError, "POSIX_phase_timers_required"):
            r["run_owned_phases"](client.TIMER_CONTRACT, lambda _: calls.append("prep"),
                lambda: True, lambda: calls.append("native"), lambda *_: None)
        self.assertEqual(calls, [])

    @unittest.skipUnless(POSIX_TIMERS, "Actual SIGALRM timers run on Linux CI / native guest OS")
    def test_actual_preparation_deadline_interrupts_and_prevents_native_activity(self):
        r = self.runtime(); contract = dict(client.TIMER_CONTRACT, preparation_seconds=.05)
        calls = []; before = time.monotonic()
        out = r["run_owned_phases"](contract, lambda _: time.sleep(1), lambda: True,
            lambda: calls.append("native"), lambda *_: calls.append("ready"))
        self.assertEqual(out["status"], "timeout"); self.assertEqual(out["phase"], "preparation")
        self.assertFalse(out["activity_started"]); self.assertEqual(calls, [])
        self.assertLess(time.monotonic() - before, .7)

    @unittest.skipUnless(POSIX_TIMERS, "Actual SIGALRM timers run on Linux CI / native guest OS")
    def test_actual_barrier_deadline_never_calls_activity(self):
        r = self.runtime(); contract = dict(client.TIMER_CONTRACT, waiting_barrier_seconds=.05)
        calls = []; out = r["run_owned_phases"](contract, lambda _: {}, lambda: time.sleep(1),
            lambda: calls.append("native"), lambda *_: None)
        self.assertEqual((out["status"], out["phase"]), ("timeout", "barrier"))
        self.assertEqual(calls, []); self.assertFalse(out["activity_started"])

    @unittest.skipUnless(POSIX_TIMERS, "Actual SIGALRM timers run on Linux CI / native guest OS")
    def test_actual_activity_deadline_is_enforced_independently(self):
        r = self.runtime(); contract = dict(client.TIMER_CONTRACT, activity_seconds_after_validated_START=.05)
        out = r["run_owned_phases"](contract, lambda _: {}, lambda: True,
            lambda: time.sleep(1), lambda *_: None)
        self.assertEqual((out["status"], out["phase"]), ("timeout", "activity"))
        self.assertTrue(out["activity_started"]); self.assertFalse(out["activity_complete"])

    @unittest.skipUnless(POSIX_TIMERS, "Actual SIGALRM timers run on Linux CI / native guest OS")
    def test_real_six_second_barrier_wait_still_arms_full_twentyfive_seconds(self):
        r = self.runtime(); observed = []
        def wait(): time.sleep(6); return True
        def activity(): observed.append(signal.getitimer(signal.ITIMER_REAL)[0]); return []
        out = r["run_owned_phases"](client.TIMER_CONTRACT, lambda _: {}, wait, activity, lambda *_: None)
        self.assertEqual(out["status"], "completed"); self.assertTrue(out["activity_complete"])
        self.assertGreater(observed[0], 24.9); self.assertLessEqual(observed[0], 25)
        phases = out["phase_times_monotonic_ns"]
        self.assertGreater(phases["barrier_finished_monotonic_ns"] - phases["barrier_started_monotonic_ns"], 5_900_000_000)
        self.assertEqual(phases["activity_deadline_monotonic_ns"] - phases["activity_started_monotonic_ns"], 25_000_000_000)


if __name__ == "__main__": unittest.main()
