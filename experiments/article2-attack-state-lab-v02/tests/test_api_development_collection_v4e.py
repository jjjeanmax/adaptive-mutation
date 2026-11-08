"""Signed software fixtures for the new bounded concurrent-development schedule."""
from dataclasses import asdict, replace
from concurrent.futures import Future
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/'deployment/eve-ng-operator'),str(Path(__file__).parent)]
import api_development_collection_v4e as current
import api_development_collection_v4 as previous
import test_api_development_collection_v4 as fixtures
Connection,api=fixtures.Connection,fixtures.api


class APIConcurrentCollectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixtures.APIDevelopmentCollectionV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixtures.APIDevelopmentCollectionV4Tests.tearDownClass()

    def setUp(self):
        self.f=fixtures.APIDevelopmentCollectionV4Tests('runTest');self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.policy=current.canonical(asdict(current.CollectionPolicyV4e()))+b'\n'

    def run_capture(self,*,delay=None,submit_delay=None):
        f=self.f
        def ready(value):
            f.ready.append(value)
            return {'software_fixture_client_completed':True}
        clock_type=f.fake_clock_type()
        class DelayedFirstClock(clock_type):
            def sample(obj):
                super().sample()
                if delay is not None and len(obj.samples)==3:f.timer.sleep(delay)
        class DelayedExecutor:
            def __init__(obj,**kwargs): pass
            def submit(obj,fn,*args):
                f.timer.sleep(submit_delay);future=Future()
                try:future.set_result(fn(*args))
                except BaseException as error:future.set_exception(error)
                return future
            def shutdown(obj,**kwargs): pass
        executor=DelayedExecutor if submit_delay is not None else current.ThreadPoolExecutor
        with patch.object(current,'ActualClockChannel',DelayedFirstClock), \
             patch.object(current,'ThreadPoolExecutor',executor), \
             patch.object(api,'collect_root_prefix_v3',side_effect=f.capture):
            return current.collect_api_development_v4e(f.source_path,
                expected_source_sha256=f.source_sha,
                connections=[('SOC',Connection()),('INTERNAL',Connection())],config=f.config,
                policy_raw=self.policy,expected_policy_sha256=current.sha(self.policy),
                output_directory=f.root/'collection-e',on_ready_callback=ready,
                wall_ns=f.timer.wall,perf_counter=f.timer.perf,sleep=f.timer.sleep)

    def test_source_schedule_and_admission_limits_unchanged_with_real_extra_slack(self):
        old=asdict(previous.CollectionPolicyV4());new=asdict(current.CollectionPolicyV4e())
        for name in old:
            if name not in ('kind','client_wall_seconds'):self.assertEqual(old[name],new[name],name)
        self.assertEqual(new['client_wall_seconds'],60)
        self.assertEqual(new['minimum_READY_extra_margin_seconds'],5.)
        outcome=self.run_capture()
        self.assertEqual(outcome.status,'complete_API_V4e_acquisition_pending_independent_verification')
        self.assertEqual(len(self.f.calls),40);self.assertEqual(len(self.f.ready),1)
        budget=self.f.ready[0]['actual_release_budget']
        self.assertGreaterEqual(budget['remaining_seconds'],70)
        batch=current.verify_api_development_collection_v4e(outcome.directory,
            expected_artifact_inventory_sha256=outcome.artifact_inventory_sha256,
            expected_admission_inventory_sha256=outcome.admission_inventory_sha256,
            expected_profile_sha256=outcome.profile_sha256,expected_policy_sha256=current.sha(self.policy))
        self.assertIs(type(batch),api.VerifiedAPIBatchV3)
        self.assertEqual(batch.authorized_record()['all_record_count'],1)

    def test_late_genuine_READY_never_releases_client(self):
        outcome=self.run_capture(delay=9.)
        self.assertEqual(outcome.status,'HOLD');self.assertEqual(self.f.ready,[])
        result=json.loads((outcome.directory/'result.json').read_bytes())
        self.assertEqual(result['failure']['reason'],'insufficient_capture_horizon_no_client_release')
        self.assertTrue((outcome.directory/'poll-000/capture.json').exists())

    def test_delay_after_READY_is_rechecked_before_owned_client_callback(self):
        outcome=self.run_capture(submit_delay=9.)
        self.assertEqual(outcome.status,'HOLD');self.assertEqual(self.f.ready,[])
        ready=json.loads((outcome.directory/'READY.json').read_bytes())
        self.assertGreaterEqual(ready['last_scheduled_capture_epoch']-ready['ready_reference_epoch'],70.)
        budget=json.loads((outcome.directory/'actual-client-release-budget.json').read_bytes())
        self.assertLess(budget['remaining_seconds'],70.)
        accounting=json.loads((outcome.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(accounting['callback']['error_type'],'ValueError')

    def test_client_and_slack_cannot_be_silently_changed(self):
        for change in ({'client_wall_seconds':72},{'minimum_READY_extra_margin_seconds':0.},
                       {'poll_count':50},{'slot_envelope_seconds':100}):
            with self.assertRaisesRegex(ValueError,'new_policy_version'):
                replace(current.CollectionPolicyV4e(),**change).validate()
        with self.assertRaises(ValueError):
            current.CollectionPolicyV4e.from_bytes(current.canonical(asdict(previous.CollectionPolicyV4())),
                current.sha(current.canonical(asdict(previous.CollectionPolicyV4()))))

    def test_original_v4_implementation_is_byte_identical(self):
        self.assertEqual(hashlib.sha256(Path(previous.__file__).read_bytes()).hexdigest(),
            '6e2d5aa8417a073d3381445fcba3c45e2555b503ec87731c677fcc6848779748')
        self.assertEqual(previous.CollectionPolicyV4().client_wall_seconds,72)


if __name__=='__main__':unittest.main()
