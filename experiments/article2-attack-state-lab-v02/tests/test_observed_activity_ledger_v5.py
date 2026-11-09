"""Signed SOFTWARE G/K fixtures only; no GT, source VM, learned state or accuracy."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
O = LAB/'deployment/eve-ng-operator'
sys.path[:0] = [str(O), str(LAB/'deployment/corporate-services-v4'), str(LAB/'tests')]
import observed_activity_ledger_v5 as ledger
import test_api_development_collection_v4g as api_fixture
import test_native_development_collection_v4k as native_fixture

class ObservedHistoricalLedgerV5Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        api_fixture.APIGSoftwareTests.setUpClass()
        native_fixture.KSoftwareHarness.setUpClass()
        cls.handles = []
        try:
            cls.a = api_fixture.APIGSoftwareTests('runTest'); cls.a.setUp(); cls.handles.append(cls.a)
            original_request = cls.a.f.fixture.fixture.request
            def requests(*args, **kwargs):
                session = original_request()
                original_request('/api/items')  # actual computed denial, no login
                original_request('/api/login', method='POST', body={'username':'qa_a','password':'bad'})
                login = original_request('/api/login', method='POST', body={
                    'username':'qa_a','password':'fixture-correct'}, cookie=session['cookie'])
                original_request('/api/items', cookie=login['cookie'])
                original_request('/api/login', method='POST', body={})
                return session
            with patch.object(cls.a.f.fixture.fixture, 'request', side_effect=requests):
                cls.api_result = cls.a.capture(source_delay=1)
            cls.a.complete(cls.api_result)
            aq, nq, api, native = ledger._authorities()
            cls.api_quality = aq.verify_source_quality(cls.api_result.directory,
                verification_pins=cls.a.pins, expected_outer_module_sha256=ledger.PINS['api_development_collection_v4g'])
            profile = json.loads((cls.api_result.directory/'series/profile.json').read_bytes())
            cls.api_enrollment = api.verify_enrollment(profile,
                expected_profile_sha256=cls.api_result.profile_sha256)
            cls.k = native_fixture.KSoftwareHarness('runTest'); cls.k.setUp(); cls.handles.append(cls.k)
            cls.k.delay_handoff(9, 2.374)
            cls.native_result = cls.k.collect()
            if cls.native_result.status != native_fixture.collection.COMPLETE:
                raise AssertionError((cls.native_result.directory/'result.json').read_text())
            with patch.object(native_fixture.collection, '_providers', return_value=native_fixture.original.engine):
                cls.native_quality = nq.verify_source_quality(cls.native_result.directory,
                    verification_pins=cls.k.h.pins(cls.native_result),
                    expected_outer_module_path=O/'native_development_collection_v4k.py',
                    expected_outer_module_sha256='ca1d390b3291d0d988d4c729b1c4b5c64dd94e71dff05c3721836a8b2606a380')
            profile = json.loads((cls.native_result.directory/'series/profile.json').read_bytes())
            cls.native_enrollment = native.verify_enrollment(profile,
                expected_profile_sha256=cls.native_result.native_profile_sha256)
            cls.api_ledger = cls.receive(cls.api_quality, cls.api_enrollment)
            cls.native_ledger = cls.receive(cls.native_quality, cls.native_enrollment)
        except BaseException:
            cls.tearDownClass(); raise

    @classmethod
    def tearDownClass(cls):
        for h in getattr(cls, 'handles', []): h.doCleanups()
        cls.handles = []
        native_fixture.KSoftwareHarness.tearDownClass()
        api_fixture.APIGSoftwareTests.tearDownClass()

    @staticmethod
    def receive(quality, enrollment):
        q = quality.record(); original = quality.batch().authorized_record()
        rows = q.get('actual_prefixes', q.get('actual_pairs'))
        now = max(original['complete_epoch'], max(p['available_epoch'] for p in rows))+1
        clock = ledger.software_fixture_receiver_clock(q['run']['reference_clock_id'], samples=[now,now+.01])
        return ledger.receive_full_collection(quality, enrollment=enrollment, receiver_clock=clock)

    def query(self, received, identity, offset=1):
        value = received.record()
        return received.query(identity, as_of_epoch=value['receiver_receipt']['available_upper_epoch']+offset,
            reference_clock_id=value['run']['reference_clock_id'])

    def test_genuine_factories_and_no_JSON_or_wrong_enrollment_authority(self):
        self.assertEqual(type(self.api_quality).__name__, 'VerifiedAPISourceOpportunityQualityV4g')
        self.assertEqual(type(self.native_quality).__name__, 'VerifiedSourceOpportunityQualityV4k')
        self.assertEqual(len(self.api_ledger.record()['facts']), 6)
        self.assertGreater(len(self.native_ledger.record()['facts']), 4)
        with self.assertRaisesRegex(ValueError, 'exact_genuine'):
            ledger.receive_full_collection(self.api_quality.record(), enrollment=self.api_enrollment)
        with self.assertRaisesRegex(ValueError, 'matching_genuine_API'):
            ledger.receive_full_collection(self.api_quality, enrollment=self.native_enrollment)
        with self.assertRaisesRegex(ValueError, 'factory_required'):
            ledger.VerifiedObservedHistoricalLedgerV5(self.api_ledger.record(), self.api_quality)
        self.assertTrue(self.api_ledger.record()['receiver_receipt']['software_fixture'])
        self.assertFalse(self.api_ledger.record()['live_delivery_or_latency_qualified'])

    def test_API_attempt_completion_effect_and_no_recon_or_delivery(self):
        facts = self.api_ledger.record()['facts']
        session = next(f for f in facts if f['mechanism']['activity_code'] == 'session_context_request')
        self.assertTrue(session['mechanism']['completed'])
        self.assertFalse(session['mechanism']['effect_confirmed'])
        inventories = [f['mechanism'] for f in facts if f['mechanism']['activity_code'] == 'object_or_service_inventory']
        self.assertEqual(len(inventories), 2)
        denied = next(f for f in inventories if f['computed_application_status'] == 401)
        completed = next(f for f in inventories if f['computed_application_status'] == 200)
        self.assertTrue(denied['attempted']); self.assertFalse(denied['completed'])
        self.assertTrue(completed['completed']); self.assertFalse(completed['effect_confirmed'])
        auths = [f['mechanism'] for f in facts if f['mechanism']['activity_code'] == 'authentication_interaction']
        malformed = next(f for f in auths if f['computed_application_status'] == 400)
        self.assertTrue(malformed['authentication_route_request_attempted'])
        self.assertFalse(malformed['LDAP_bind_attempt_proved']); self.assertIsNone(malformed['authentication_result'])
        self.assertEqual({f['authentication_result'] for f in auths}, {None, 'success', 'failure'})
        self.assertTrue(all(f['mechanism']['response_delivery_proved'] is False for f in facts))
        self.assertFalse(any(f['mechanism']['activity_code'] == 'surface_probe_pattern' for f in facts))

    def test_role_context_is_not_a_mechanism_input_and_object404_not_absolute_absence(self):
        # Genuine source admissions are used, then ONLY the pure semantic mapper
        # is tested for forbidden metadata dependencies.  These JSON copies do
        # not mint source authority or pretend to be new genuine observations.
        api = ledger._authorities()[2]
        originals = api.APIAsOfAdmissionV3(self.api_enrollment).ingest(self.api_quality.batch(),
            admitted_at_epoch=self.api_ledger.record()['receiver_receipt']['before_epoch'])
        one = originals[0].authorized_record(); first = ledger._api_mechanism(one)
        alternate = copy.deepcopy(one)
        alternate['payload']['api_fact']['source_context'] = {
            'private_role':'attacker', 'permit':'revoked', 'intent':'malicious', 'QA_role':'benign'}
        alternate['private_GT'] = 5
        self.assertEqual(ledger._api_mechanism(alternate), first)
        alternate['payload']['api_fact'].update(method='GET',route='/api/items/123',status=404)
        lookup = ledger._api_mechanism(alternate)
        self.assertIsNone(lookup['activity_code']); self.assertFalse(lookup['effect_confirmed'])
        self.assertIn('not_mapped', lookup['unresolved_reason'])

    def test_exact_entity_SID_scope_and_source_epoch_no_foreign_projection(self):
        identity = self.api_ledger.identities()[0]
        correct = self.query(self.api_ledger, identity)
        self.assertTrue(all(f['identity'] == identity for f in correct['positive_historical_facts']))
        for key, value in [('server_session_id','foreign'), ('target_scope_id','INTERNAL'),
                           ('public_entity_id','foreign'), ('session_source_epoch', {'asset_id':'foreign'})]:
            changed = copy.deepcopy(identity); changed[key] = value
            with self.assertRaisesRegex(ValueError, 'exact_observed_entity'):
                self.query(self.api_ledger, changed)
        native = self.native_ledger
        for identity in native.identities():
            self.assertTrue(all(f['identity'] == identity for f in self.query(native,identity)['positive_historical_facts']))

    def test_receiver_floor_strict_asof_no_retrospective_quality_or_age_refresh(self):
        received = self.native_ledger; identity = received.identities()[0]
        exact = self.query(received, identity, 0)
        self.assertEqual(exact['positive_historical_facts'], [])
        self.assertEqual(exact['historical_source_breaks'], [])
        self.assertFalse(exact['source_quality']['eligible'])
        now, later = self.query(received,identity), self.query(received,identity,1000)
        self.assertEqual(now['positive_historical_facts'], later['positive_historical_facts'])
        facts = received.record()['facts']
        self.assertTrue(all(f['occurred_point_epoch'] < f['receiver_available_upper_epoch'] for f in facts))
        self.assertTrue(all(f['historical_fact_not_current_activity'] for f in facts))
        self.assertIsNone(now['current_workflow_state']); self.assertIsNone(now['activity_probability'])
        self.assertIsNone(now['attacker_state_Gamma']); self.assertEqual(now['old_six_state_consumer_action'],'HOLD')
        q = self.api_quality.record(); original = self.api_quality.batch().authorized_record()
        early = original['complete_epoch']-1
        with self.assertRaisesRegex(ValueError, 'NO_future_bump'):
            ledger.receive_full_collection(self.api_quality, enrollment=self.api_enrollment,
                receiver_clock=ledger.software_fixture_receiver_clock(q['run']['reference_clock_id'], samples=[early,early+1]))
        with self.assertRaisesRegex(ValueError, 'reference_domain'):
            ledger.receive_full_collection(self.api_quality, enrollment=self.api_enrollment,
                receiver_clock=ledger.software_fixture_receiver_clock('foreign-clock', samples=[1e9,1e9+1]))

    def test_gap_and_positive_history_coexist_never_benign_fill(self):
        for received in (self.api_ledger,self.native_ledger):
            self.assertTrue(received.record()['source_quality_had_breaks'])
            replies = [self.query(received,identity) for identity in received.identities()]
            reply = next(r for r in replies if r['positive_historical_facts'])
            self.assertTrue(reply['state_of_observation']['historical_collection_gap_recorded'])
            self.assertTrue(reply['historical_source_breaks'])
            self.assertFalse(reply['absence_implies_q0'])
            self.assertIsNone(reply['activity_predictive_set'])
            self.assertEqual(reply['quality_scope'],'finite_original_collection_not_current_continuity')

    def test_child_inventory_read_require_own_proved_open_and_lineage(self):
        value = self.native_ledger.record()
        children = [f for f in value['facts'] if f['identity']['target_scope_id'] == 'INTERNAL'
            and f['mechanism']['activity_code'] in ('object_or_service_inventory','local_object_read')]
        self.assertTrue(children)
        self.assertTrue(any(f['mechanism']['activity_code'] == 'local_object_read' for f in children))
        self.assertTrue(all(len(f['support_event_ids']) >= 3 for f in children))
        native = ledger._authorities()[3]
        records = [r.authorized_record() for r in native.NativeV3AsOfAdmission(self.native_enrollment).ingest(
            self.native_quality.batch(), admitted_at_epoch=value['receiver_receipt']['before_epoch'])]
        child = next(r for r in records if r['record_type']=='activity'
            and r['target_scope_id']=='INTERNAL' and r['payload']['native_fact']['operation']=='collection_action')
        own = ledger._native_mechanism(child, records)[0]
        self.assertEqual(own['activity_code'],'local_object_read')
        without_context = [r for r in records if r['record_type'] != 'lineage_update']
        missing = ledger._native_mechanism(child, without_context)[0]
        self.assertIsNone(missing['activity_code']); self.assertFalse(missing['effect_confirmed'])
        foreign = copy.deepcopy(child); foreign['server_session_id'] = 'foreign-SID'
        self.assertIsNone(ledger._native_mechanism(foreign, records)[0]['activity_code'])

if __name__ == '__main__': unittest.main(defaultTest='ObservedHistoricalLedgerV5Tests')
