"""New bounded payloads on real serialized WSGI fixtures; no VM or measured GT."""
import copy
from pathlib import Path
import sys
import unittest
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/'deployment/corporate-services-v4'),str(Path(__file__).parent)]
import development_background_v4e as bg
import development_http_progression_v4e as fg
import test_normal_client_driver_metrics_v4 as fixture

class NewBoundedClientsV4eTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.FixtureBoundClientV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture.FixtureBoundClientV4Tests.tearDownClass()
    def setUp(self):
        self.f=fixture.FixtureBoundClientV4Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.e=self.f.enrollment
        self.r={'schema_version':4,'kind':bg.KIND,'run_id':str(uuid.uuid4()),'source_sha256':bg.source_pins(),'client_enrollment_path':'/etc/software/enrollment.json','client_enrollment_raw_sha256':bg.sha(bg.canonical(self.e)+b'\n'),'requests_per_second':20,'blocks':1,'steady_seconds':45,'wall_seconds':58,'gate_seconds':10,'outer_kill_grace_seconds':2,'physical_owned_bound_seconds':60}

    def test_one_actual_serialized_global_block_not_twenty_per_browser_and_genuine_join(self):
        from threading import local
        import time
        from unittest.mock import patch

        # This fixture checks the global slot allocation and the actual WSGI
        # join. CI contention and journal fsync can stall a worker for more
        # than one browser period. Give each worker a logical pacing clock
        # in this fresh scheduler namespace only. Never dispatch early.
        # Request, server, journal and driver clocks remain real.
        class PacingClock(local):
            now = 0.0
            def monotonic(self):
                return self.now
            def monotonic_ns(self):
                return round(self.now * 1e9)
            def sleep(self, delay):
                self.now += delay
                time.sleep(max(0, self.now - time.monotonic()))

        scheduler = bg.client.scheduler_namespace()
        scheduler['time'] = PacingClock()
        called=[]
        def gate(*_):called.append(True);self.assertEqual(len(self.f.records()),0)
        with patch.object(bg.client, 'scheduler_namespace', return_value=scheduler):
            result=bg.run(self.r,self.e,self.f.folder,offline_identity=self.f.identity,session_factory=self.f.session,password_provider=lambda _:'fixture-correct',root_gate=gate,fixture_duration=1)
        self.assertTrue(result['status'].startswith('completed'));self.assertEqual(called,[True]);self.assertEqual(len(self.f.sessions),5)
        joined=bg.reconcile_source((self.f.folder/'producer-v4.json').read_bytes(),(self.f.folder/'requests-v4.jsonl').read_bytes(),self.e,(self.f.folder/'completed-01.json').read_bytes(),self.f.batch())
        self.assertEqual(joined['block']['recorded_slots'],20);self.assertEqual(joined['block']['counts']['warmup_source_confirmed_200'],20)
        self.assertEqual(joined['block']['counts'].get('unmatched',0),0);self.assertEqual(len(self.f.records()),40)
        self.assertEqual(joined['block']['counts'].get('skipped', 0), 0)
        self.assertEqual(joined['block']['counts']['measurement_source_confirmed_200'], 20)
        self.assertEqual(sorted((r['slot'], r['browser']) for r in joined['matched_records']
                                if r['phase'] == 'measurement'), [(n, n % 5) for n in range(20)])
        self.assertEqual(joined['independent_new_components'],0)
        with self.assertRaisesRegex(ValueError,'genuine_full_series_typed'):
            bg.reconcile_source((self.f.folder/'producer-v4.json').read_bytes(),(self.f.folder/'requests-v4.jsonl').read_bytes(),self.e,(self.f.folder/'completed-01.json').read_bytes(),self.f.batch().authorized_record())

    def test_old_two_blocks_and_larger_rates_or_hidden_timeout_extensions_are_rejected(self):
        for changes in({'blocks':2},{'steady_seconds':30},{'requests_per_second':100},{'wall_seconds':60},{'physical_owned_bound_seconds':62},{'gate_seconds':20}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):bg.validate({**self.r,**changes},self.e)
        with self.assertRaisesRegex(ValueError,'software_fixture_only'):
            bg.run(self.r,self.e,self.f.folder,fixture_duration=1)
        self.assertEqual(len(self.f.records()),0)

    def foreground(self,gap=8,action='progression'):
        e={k:v for k,v in self.e.items()if k!='absent_object_id'}
        e.update(kind=fg.ENROLLMENT,source_sha256=fg.source_pins(),actor_id='known_actor',component_id='existing_component')
        r={'schema_version':4,'kind':fg.RESERVATION,'run_id':str(uuid.uuid4()),'client_enrollment_path':'/etc/software/enrollment.json','client_enrollment_raw_sha256':fg.sha(fg.canonical(e)+b'\n'),'source_sha256':fg.source_pins(),'gap_seconds':gap,'wall_seconds':58,'gate_seconds':10,'action_plan':action}
        return e,r

    def test_gap8_new_seven_request_plan_is_explicit_old_nine_request_plan_not_squeezed(self):
        e,r=self.foreground();self.assertEqual(fg.ACTION_PLANS['progression'],(3,1));fg.validate_reservation(r,e)
        with self.assertRaisesRegex(ValueError,'does_not_fit_owned_60'):
            fg.validate_reservation({**r,'action_plan':'catalog_3fail'},e)
        result=fg.run(e,r,self.f.folder,offline_identity=self.f.identity,session_factory=self.f.session,password_provider=lambda _:'fixture-correct',gate=lambda *_:None,sleep=lambda _:None)
        self.assertEqual(result['complete_attempts'],7);self.assertTrue(result['status'].startswith('completed'))
        joined=fg.reconcile_source(*[(self.f.folder/n).read_bytes()for n in('producer-progression-v4.json','attempts-progression-v4.jsonl')],e,self.f.batch())
        self.assertEqual([v['status']for v in joined['matched_effects']],[200,401,401,401,200,200,200]);self.assertEqual(joined['unmatched_complete_attempts'],0)

if __name__=='__main__':unittest.main()
