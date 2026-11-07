"""Two normal blocks share one actor ledger and retain setup/drain separately."""
import copy
import json
from pathlib import Path
import sys
import unittest
import uuid
LAB=Path(__file__).resolve().parents[1];sys.path[:0]=[str(LAB/'deployment/corporate-services-v4'),str(Path(__file__).parent)]
import development_background_v4 as background
import test_normal_client_driver_metrics_v4 as fixtures

class TwoBlockBackgroundV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.FixtureBoundClientV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.FixtureBoundClientV4Tests.tearDownClass()
    def setUp(self):
        self.f=fixtures.FixtureBoundClientV4Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups);self.e=self.f.enrollment;self.r={'schema_version':4,'kind':background.KIND,'run_id':str(uuid.uuid4()),'source_sha256':background.source_pins(),'client_enrollment_path':'/etc/fixture/enrollment.json','client_enrollment_raw_sha256':background.sha(background.canonical(self.e)+b'\n'),'requests_per_second':20,'blocks':2,'steady_seconds':30,'wall_seconds':72,'gate_seconds':5}
    def test_two_real_serialized_WSGI_blocks_keep_global_rates_and_original_block_coordinates(self):
        gate=[]
        def before(*_):gate.append(len(self.f.records()));self.assertEqual(len(self.f.records()),0)
        result=background.run(self.r,self.e,self.f.folder,offline_identity=self.f.identity,session_factory=self.f.session,password_provider=lambda _:'fixture-correct',root_gate=before,fixture_duration=1);self.assertTrue(result['status'].startswith('completed'));self.assertEqual(gate,[0]);self.assertEqual(len(result['blocks']),2)
        completed={b:(self.f.folder/('completed-%02d.json'%b)).read_bytes()for b in(1,2)};report=background.reconcile_source((self.f.folder/'producer-v4.json').read_bytes(),(self.f.folder/'requests-v4.jsonl').read_bytes(),self.e,completed,self.f.batch())
        for b in(1,2):
            block=report['blocks'][b];self.assertEqual(block['recorded_slots'],20);self.assertEqual(block['unrecorded_planned_slots'],0);self.assertEqual(block['counts']['warmup_source_confirmed_200'],20);self.assertEqual(block['counts'].get('unmatched',0),0);self.assertLessEqual(block['source_confirmed_measurement_200_per_second'],20)
        self.assertEqual(len(self.f.sessions),10);self.assertFalse(report['partial_tail']);self.assertTrue(report['two_blocks_are_not_independent_components'])
        with self.assertRaisesRegex(ValueError,'genuine_full_series_typed'):background.reconcile_source((self.f.folder/'producer-v4.json').read_bytes(),(self.f.folder/'requests-v4.jsonl').read_bytes(),self.e,completed,self.f.batch().authorized_record())
    def test_reservation_cannot_turn_into_unbounded_load_or_rewrite_frozen_block_semantics(self):
        for changes in({'requests_per_second':21},{'blocks':3},{'steady_seconds':60},{'wall_seconds':73},{'gate_seconds':10}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):background.validate({**self.r,**changes},self.e)
        self.assertEqual(len(self.f.records()),0)
if __name__=='__main__':unittest.main()
