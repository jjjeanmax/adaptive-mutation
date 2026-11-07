"""Console/control software fixtures; no credential, VM or network execution."""
import base64
from dataclasses import replace
import json
from pathlib import Path
import re
import shlex
import sys
import time
import unittest
from unittest.mock import patch
import zlib

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB/"deployment/eve-ng-operator"))
import native_development_client_v4 as client


class Channel:
    def __init__(self): self.frames = []
    def sendall(self, raw): self.frames.append(raw)


class Console:
    def __init__(self, owner): self.owner = owner
    def read_until(self, parser, timeout):
        r = self.owner.reservation
        return {"kind":"native_V4_private_client_ready", "nonce":self.owner.nonce,
            "uid":1000, "boot_id":self.owner.boot, "source_sha256":client.PINS,
            "actor_id":r.actor_id, "principal":r.principal, "certificate_DER_sha256":r.certificate_DER_sha256,
            "pid":123, "start_ticks":456, "process_group_id":120,
            "executable_sha256":"a"*64, "argv_sha256":"b"*64}


class NativeClientV4Tests(unittest.TestCase):
    def reservation(self):
        return client.NativeClientReservationV4("actor-opaque-1", "u"+"a"*24,
            "c"*64, "d"*64, "run-opaque-1", "DEV-opaque-1", "e"*64)

    def controller(self):
        value = client.NativeDevelopmentClientV4.__new__(client.NativeDevelopmentClientV4)
        value.reservation = self.reservation(); value.boot = "fixture-boot"
        value.wall_ns = lambda:100_000_000_000
        value.perf_ns = time.perf_counter_ns
        value.same_process = lambda:None
        value.channel = Channel(); value.console = Console(value)
        value.started = value.finished = value.released = False
        value.nonce = value.client_pid = value.client_start_ticks = value.client_pgid = None
        return value

    def ready(self):
        r = self.reservation()
        return {"kind":"NATIVE_DEVELOPMENT_V4_READY", "run_id":r.run_id, "component_id":r.component_id,
            "source_receipt_sha256":r.source_receipt_sha256, "client_wall_seconds":25,
            "last_scheduled_capture_epoch":148}

    def test_actor_paths_and_reservations_refuse_escapes_and_unbounded_actions(self):
        r = self.reservation().validate()
        self.assertEqual(r.credentials_directory,
            "/home/lab02/.config/lab02-corporate-cohort-v4/actor-opaque-1")
        for changed in (replace(r, actor_id=".."), replace(r, actor_id="../../foreign"),
                        replace(r, code_directory="/opt/lab02/../foreign"),
                        replace(r, actions=("shell",)), replace(r, interval_seconds=3),
                        replace(r, certificate_DER_sha256="unverified")):
            with self.subTest(changed=changed), self.assertRaises(ValueError): changed.validate()

    def test_actual_public_wrapper_is_bounded_no_key_body_and_single_persistent_run(self):
        value = self.controller(); receipt = value.start()
        frame = value.channel.frames[0]
        self.assertLessEqual(len(frame), 3500)
        self.assertEqual(receipt["control"]["actor_id"], self.reservation().actor_id)
        self.assertIn(b"/usr/bin/timeout --signal=TERM --kill-after=2 25s", frame)
        tokens = shlex.split(frame.decode())
        execute = next(token for token in tokens if token.startswith("import base64,zlib;exec"))
        encoded = re.search(r"b64decode\('([A-Za-z0-9+/=]+)'\)", execute)[1]
        program = zlib.decompress(base64.b64decode(encoded)).decode()
        compile(program, "<software-test-wrapper>", "exec")
        self.assertEqual(program.count("native_client_v3.run("), 1)
        self.assertIn("SPKI_SHA='"+"d"*64+"'", program)
        self.assertIn("CERT_DER_SHA='"+"c"*64+"'", program)
        self.assertNotIn("BEGIN PRIVATE KEY", program)
        self.assertNotIn("client.key').read_bytes", program)
        self.assertIn("check.load_cert_chain", program)
        self.assertIn("remote_read_fixture", program)
        with self.assertRaisesRegex(ValueError, "only_once"): value.start()

    def test_exact_READY_releases_once_only_and_mismatches_send_no_stimulus(self):
        value = self.controller(); value.start(); before = len(value.channel.frames)
        for key, other in (("kind", "not-proof"), ("run_id", "other"),
                           ("component_id", "other"), ("source_receipt_sha256", "f"*64),
                           ("last_scheduled_capture_epoch", 110)):
            ready = self.ready(); ready[key] = other
            with self.subTest(key=key), self.assertRaises(ValueError): value.release(ready)
            self.assertEqual(len(value.channel.frames), before)
        value.release(self.ready())
        self.assertTrue(value.released)
        self.assertEqual(value.channel.frames[-1], ("START "+value.nonce+"\n").encode())
        with self.assertRaises(ValueError): value.release(self.ready())
        self.assertEqual(len(value.channel.frames), before+1)

    def test_expired_owned_barrier_aborts_without_start_or_foreign_signals(self):
        value = self.controller(); value.start()
        value.launch_monotonic = time.monotonic()-11
        with self.assertRaisesRegex(ValueError, "deadline_expired"): value.release(self.ready())
        self.assertEqual(value.channel.frames[-1], ("ABORT "+value.nonce+"\n").encode())
        self.assertFalse(value.released)
        self.assertFalse(any(b"kill " in raw or b"Ctrl" in raw for raw in value.channel.frames))

    def test_client_clock_capsule_rejects_unbracketed_or_changed_lifecycle(self):
        samples=[]
        for index in range(4):
            samples.append({'accepted':True,'reference_before_epoch':100+index,
                'reference_after_epoch':100+index+.1,'qpc_duration_ns':100000000,
                'native':{'native_epoch':90+index,'native_monotonic_ns':index+1,'boot_id':'boot'},
                'qemu_binding':{'pid':123,'start_ticks':456}})
        result=client.client_clock_support_v4(samples,'fixture-clock')
        self.assertAlmostEqual(result['offset_seconds'],10.05)
        self.assertFalse(result['native_evidence']);self.assertFalse(result['ground_truth'])
        changed=[dict(s)for s in samples];changed[-1]=dict(samples[-1],native=dict(samples[-1]['native'],boot_id='other'))
        with self.assertRaisesRegex(ValueError,'lifecycle_changed'):client.client_clock_support_v4(changed,'fixture-clock')
        changed=[dict(s)for s in samples];changed[-1]=dict(samples[-1],native=dict(samples[-1]['native'],native_epoch=93.3))
        with self.assertRaisesRegex(ValueError,'unbracketed'):client.client_clock_support_v4(changed,'fixture-clock')

    def test_deferred_footer_drain_gets_transport_budget_without_extending_owned_timeout(self):
        value=self.controller();launch=value.start();value.released=True
        value.launch_monotonic=time.monotonic()-50;budgets=[]
        records=[{'operation':operation,'result':'success'}for operation in('open_session',*value.reservation.actions)]
        def drain(predicate,timeout):
            budgets.append(timeout)
            return 0,[{'kind':'native_V4_private_client_finished','records':records}]
        value.console.read_until=drain;value.console._fixed_frame=lambda command:{'owned_group_members':[]}
        outcome=value.finish()
        self.assertTrue(outcome['complete']);self.assertEqual(budgets,[2.])
        self.assertEqual(launch['external_wall_seconds'],25)


if __name__ == "__main__": unittest.main()
