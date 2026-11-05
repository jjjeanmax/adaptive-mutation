"""Byte-equality and candidate-count checks; no live source or accuracy tests."""
import copy
import importlib.util
import json
import math
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB));sys.path.insert(0,str(LAB/'deployment/continuous-native-r08b'))
import enterprise_context as original
import indexed_windows_r08b as indexed


def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def event(number=0):return {'event_id':'event-'+str(number),'source':'http','sensor_id':'api',
    'session_id':'real-sid','request_id':'request-'+str(number),'peer_ip':'10.10.10.10','subject_id':'10.10.10.10',
    'occurred_s':number+.1,'received_s':number+.2,'occurred_epoch':1000+number+.1,'operation':'http_request',
    'target':'DMZ.API','route':'/api/items','method':'GET','status':200,'result':'success'}
def binding(number=0,principal='employee'):
    return {'verified':True,'authority':'application','selector':{'event_id':'event-'+str(number),'sensor_id':'api'},
        'principal_id':principal,'valid_from_s':0.,'valid_until_s':10000.,'source_context':{'identity_verified':True,'principal_type':'employee'}}


class IndexedWindowTests(unittest.TestCase):
    def equal(self,events,bindings):
        before_globals=dict(original.build_windows.__globals__)
        expected=original.build_windows(copy.deepcopy(events),window_seconds=2.,identity_enrichment={'bindings':copy.deepcopy(bindings)},trusted_proxies=('10.10.10.10/32',))
        actual=indexed.build_windows(copy.deepcopy(events),window_seconds=2.,identity_enrichment={'bindings':copy.deepcopy(bindings)},trusted_proxies=('10.10.10.10/32',))
        self.assertEqual(canonical(expected),canonical(actual))
        self.assertIs(original.build_windows.__globals__['_resolve'],before_globals['_resolve'])
        return actual
    def test_exact_generic_overlapping_and_ambiguous_bindings_keep_order_and_bytes(self):
        events=[event(0),event(1),event(2)]
        generic=binding(0);generic['selector']={'sensor_id':'api','session_id':'real-sid'}
        deny=copy.deepcopy(generic);deny['source_context']['identity_verified']=False
        self.equal(events,[generic,binding(0),deny,binding(1,'different-principal'),binding(2)])
    def test_anonymous_and_authenticated_actual_session_shapes_keep_bytes(self):
        events=[event(0),event(1)]
        anonymous={'verified':True,'authority':'application','namespace':'actual-api','issuer_sensor_id':'api','server_session_id':'anonymous-sid',
            'entity_kind':'server_session','selector':{'event_id':'event-0','sensor_id':'api'},'valid_from_s':0.,'valid_until_s':10.,
            'source_context':{'identity_verified':False,'principal_type':'unknown'}}
        authenticated=copy.deepcopy(anonymous);authenticated.update(entity_kind='authenticated_session',server_session_id='ldap-rotated-sid',principal_id='employee')
        authenticated['selector']['event_id']='event-1';authenticated['source_context']={'identity_verified':True,'principal_type':'employee'}
        authenticated['authentication_proof']={'method':'ldap_session','sensor_id':'api','evidence_ref':'actual-login-journal-reference'}
        self.equal(events,[anonymous,authenticated])
    def test_real_V2_returned_sessions_and_ldap_rotation_match_original_bytes(self):
        spec=importlib.util.spec_from_file_location('indexed_real_api_fixture',LAB/'deployment/corporate-services-v2/tests/test_api_v2.py')
        fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
        fixture.V2Tests.setUpClass()
        try:
            api=fixture.V2Tests(methodName='runTest');api.setUp()
            first=api.request();login=api.login(cookie=first['cookie']);api.request('/api/items',cookie=login['cookie'])
            admitted=api.replay();events=[];bindings=[]
            for row,assessments in admitted:
                access=row['access'];session=row['session_after'];identifier=access['request_id'];epoch=access['time']
                events.append({'event_id':identifier,'source':'http','sensor_id':access['sensor_id'],'request_id':identifier,
                    'session_id':session['session_id'],'occurred_epoch':epoch,'occurred_s':epoch-90.,'received_s':12.,
                    'peer_ip':access['remote_addr'],'subject_id':access['remote_addr'],'operation':'http_request','target':'DMZ.API',
                    'route':access['uri'],'method':access['request_method'],'status':access['status'],'result':'success'})
                value={'verified':True,'authority':'application','namespace':fixture.c.NAMESPACE,'issuer_sensor_id':access['sensor_id'],
                    'server_session_id':session['session_id'],'selector':{'event_id':identifier,'sensor_id':access['sensor_id']},
                    'valid_from_epoch':epoch,'valid_until_epoch':math.nextafter(epoch+access['request_time'],math.inf)}
                if session['principal'] is None:value.update(entity_kind='server_session',source_context={'identity_verified':False,'principal_type':'unknown'})
                else:value.update(entity_kind='authenticated_session',principal_id=assessments['http'].to_dict()['principal_id'],
                    source_context=assessments['http'].source_context,authentication_proof={'method':'ldap_session','sensor_id':access['sensor_id'],'evidence_ref':session['authentication_ref']})
                bindings.append(value)
            result=self.equal(events,bindings)
            self.assertEqual(len({r['family_id']for r in result}),2)
        finally:fixture.V2Tests.tearDownClass()
    def test_invalid_unrelated_binding_still_raises_same_original_error(self):
        broken=binding(999);broken['valid_until_s']=-1.
        for function in(original.build_windows,indexed.build_windows):
            with self.assertRaisesRegex(ValueError,'validity interval'):
                function([event()],identity_enrichment={'bindings':[binding(),broken]})
    def test_invalid_event_epoch_not_hidden_by_absent_matching_binding(self):
        invalid=event();invalid['occurred_epoch']='bad'
        for function in(original.build_windows,indexed.build_windows):
            with self.assertRaisesRegex(ValueError,'occurred_epoch'):
                function([invalid],identity_enrichment={'bindings':[binding(999)]})
    def test_missing_and_nonstring_event_ids_follow_original_str_matching(self):
        events=[event(0),event(1)];events[0]['event_id']=7;events[1].pop('event_id')
        first=binding(0);first['selector']['event_id']='7'
        self.equal(events,[first,binding(1)])
    def test_large_exact_inventory_candidate_scans_are_linear_without_timing_assertion(self):
        size=2500;events=[event(i)for i in range(size)];bindings=[binding(i)for i in range(size)]
        original_resolver=original._resolve;counts=[]
        def counted(event,candidates,proxies):counts.append(len(candidates));return original_resolver(event,candidates,proxies)
        with patch.object(original,'_resolve',counted):
            rows=indexed.build_windows(events,identity_enrichment={'bindings':bindings})
        self.assertEqual(len(counts),size);self.assertEqual(sum(counts),size)
        self.assertEqual(sum(len(row['events'])for row in rows),size)
    def test_repeated_calls_do_not_reuse_prior_binding_index(self):
        self.equal([event()],[binding()])
        result=self.equal([event()],[binding(1)])
        self.assertTrue(result[0]['correlation']['ambiguous'])


if __name__=='__main__':unittest.main()
