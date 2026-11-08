"""Prospective metadata checks; fixtures do not create actual source or GT."""
import copy
from pathlib import Path
import sys
import unittest
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/corporate-cohort-v4'))
import prospective_development_v4 as p


def uid(n):return str(uuid.UUID(int=n))


def old_manifest():
    actors=[uid(n) for n in range(100,134)];components=[uid(n) for n in range(200,212)]
    owners={};by_slot={};offset=0
    for slot,component in enumerate(components,1):
        count=2 if slot in (10,11) else 3
        owned=actors[offset:offset+count];offset+=count;owners[component]=owned
        by_slot[slot]={'background':owned[0],'native':owned[1],'primary':owned[2] if count==3 else None}
    slots=list(range(1,11))+[10,11,12,7,8,9]
    rows=[]
    for i,slot in enumerate(slots,1):
        actions=['inventory','inventory','remote_inventory','remote_inventory','remote_read_fixture','remote_read_fixture']
        if i>=14:actions=[('inventory','remote_inventory','remote_read_fixture')[i-14]]*7
        rows.append({'row':i,'original_slot':slot,'original_component_id':components[slot-1],
            'reuses_original_materials':True,'independent_new_actors_or_components':0,'label_state':None,
            'engineering_run_id':uid(500+i),'HTTP_profile_run_id':uid(600+i),'native_profile_run_id':uid(700+i),
            'HTTP_primary_actor_id':by_slot[slot]['primary'],'HTTP_background_actor_id':by_slot[slot]['background'],
            'native_actor_id':by_slot[slot]['native'],'HTTP_background_global_RPS':(1,1,5,5,20,20,5,20,1,5,5,20,1,5,20,1)[i-1],
            'HTTP_primary_action_plan':'progression','HTTP_primary_gap_seconds':2,'native_actions':actions,'native_interval_seconds':2.02})
    return {'schema_version':1,'kind':'prospective_DEV16_joint_API_native_engineering_v4e','series_id':uid(10),
        'formal_or_TEST_or_model_actions':False,'source_facts_and_GT_created_by_plan':False,
        'original_component_ids':components,'original_actor_ids':actors,'original_actor_ids_by_component':owners,'rows':rows,'policy':{
            'maximum_rows':16,'maximum_row_wall_seconds':180,'maximum_whole_suite_wall_seconds':2880,
            'API_source_polls':40,'API_source_period_seconds':2.,'API_source_envelope_seconds':80,
            'native_source_polls_per_asset':12,'native_source_period_seconds':4.,'native_source_span_limit_seconds':60,
            'native_source_capsule_limit':32}}


class ProspectiveManifestTests(unittest.TestCase):
    def make(self):
        return p.amend_finite16(old_manifest(),previous_raw_sha256='a'*64,readiness_raw_sha256='b'*64,
            series_id=uid(11),source_pins={'payload.py':'c'*64})

    def test_matched_q2_holding_adds_no_row_actor_or_component_and_preserves_old(self):
        old=old_manifest();before=copy.deepcopy(old)
        new=p.amend_finite16(old,previous_raw_sha256='a'*64,readiness_raw_sha256='b'*64,
            series_id=uid(11),source_pins={'payload.py':'c'*64})
        self.assertEqual(old,before)
        self.assertEqual((len(new['rows']),len(new['original_actor_ids']),len(new['original_component_ids'])),(16,34,12))
        self.assertTrue(new['prospective_freeze']['elapsed_memory_support_not_claimed'])
        self.assertTrue(all(new['rows'][i-1]['HTTP_primary_action_plan']=='catalog_3fail' for i in (4,7)))
        self.assertTrue(all(new['rows'][i-1]['HTTP_primary_gap_seconds']==4 for i in (4,7)))
        self.assertTrue(all(a['engineering_run_id']!=b['engineering_run_id'] for a,b in zip(old['rows'],new['rows'])))

    def test_invalid_nine_request_eight_second_gap_and_changed_source_cadence_refused(self):
        new=self.make();new['rows'][6]['HTTP_primary_gap_seconds']=8
        with self.assertRaisesRegex(ValueError,'does_not_fit_owned'):p.validate_manifest(new)
        new=self.make();new['policy']['native_source_period_seconds']=8.
        with self.assertRaisesRegex(ValueError,'unchanged_source'):p.validate_manifest(new)

    def test_fake_independence_and_phase_conditional_loads_are_not_accepted(self):
        new=self.make();new['rows'][13]['independent_new_actors_or_components']=1
        with self.assertRaisesRegex(ValueError,'no_new_independence'):p.validate_manifest(new)
        new=self.make()
        for i in (7,8,9):new['rows'][i-1]['HTTP_background_global_RPS']=20
        with self.assertRaisesRegex(ValueError,'span_all_background'):p.validate_manifest(new)

    def test_existing_global_actor_from_other_component_and_degenerate_load_idle_are_rejected(self):
        new=self.make();new['rows'][0]['native_actor_id']=new['rows'][1]['native_actor_id']
        with self.assertRaisesRegex(ValueError,'component_actor_material'):p.validate_manifest(new)
        new=self.make();new['rows'][0]['HTTP_background_global_RPS']=True
        with self.assertRaisesRegex(ValueError,'background_load_levels'):p.validate_manifest(new)
        new=self.make();new['rows'][0]['native_interval_seconds']=0.
        with self.assertRaisesRegex(ValueError,'closed_native_actions'):p.validate_manifest(new)
        new=self.make();new['rows'][13]['native_interval_seconds']=2.99
        with self.assertRaisesRegex(ValueError,'does_not_fit_server_lease'):p.validate_manifest(new)


class ProspectiveSeedTests(unittest.TestCase):
    def setUp(self):
        self.binding={'component_id':uid(20),'actor_id':uid(21),'original_credential_root_id':uid(22),
            'public_receipt_raw_sha256':'a'*64,'native_certificate_sha256':'b'*64}
        self.epoch={'asset_id':'DMZ','boot_id':uid(23),'producer_id':uid(24)}
        self.seed=p.make_seeded_initial_condition(binding=self.binding,source_epoch=self.epoch,target_scope='DMZ',
            reference_clock_id='reference-clock',source_activation_receipt_sha256='c'*64,source_activation_bracket=[100.,101.],
            declared_initial_condition_bracket=[102.,103.],root_review_receipt_sha256='d'*64)

    def check(self,**args):
        return p.validate_seeded_initial_condition(self.seed,binding=self.binding,source_epoch=self.epoch,
            reference_clock_id='reference-clock',**args)

    def test_prospective_declaration_needs_later_actual_capture_and_START_for_timing_check(self):
        self.assertFalse(self.check()['actual_pre_capture_and_START_timing_checked'])
        result=self.check(first_capture_bracket=[104.,105.],client_release_bracket=[106.,107.])
        self.assertTrue(result['actual_pre_capture_and_START_timing_checked'])
        self.assertFalse(result['phase_q3_produced']);self.assertFalse(result['exploit_measured'])

    def test_retrospective_declaration_and_partial_release_clock_are_rejected(self):
        with self.assertRaisesRegex(ValueError,'retrospective_seed'):
            self.check(first_capture_bracket=[102.5,104.],client_release_bracket=[106.,107.])
        with self.assertRaisesRegex(ValueError,'both_actual'):
            self.check(first_capture_bracket=[104.,105.])
        self.seed['declared_initial_condition_bracket']=[100.,101.]
        with self.assertRaisesRegex(ValueError,'follow_actual_source'):
            self.check()

    def test_material_epoch_scope_or_exploitation_claim_cannot_be_substituted(self):
        original=copy.deepcopy(self.seed)
        for key,value in (('actor_id',uid(25)),('target_scope','INTERNAL'),('assumptions',['actual_exploit_measured'])):
            self.seed=copy.deepcopy(original);self.seed[key]=value
            with self.assertRaises(ValueError):self.check()
        self.seed=copy.deepcopy(original);self.epoch['producer_id']=uid(26)
        with self.assertRaisesRegex(ValueError,'actual_seeded_DMZ'):self.check()


class ActualPublicIAMProjectionTests(unittest.TestCase):
    def setUp(self):
        self.entry={'uid':'actual_public_user','entryUUID':uid(30),'description':['controlled QA_admin_like actor']}
        self.subject={'kind':'ldap_principal','identifier':'actual_public_user','principal_id':'registry-alias',
                      'principal_type':'employee','allowlisted':True}

    def project(self):
        return p.public_IAM_subject_from_observed_LDAP(self.entry,self.subject,
            registry_sha256='e'*64,public_metadata_receipt_sha256='f'*64)

    def test_only_observed_public_description_not_permission_or_private_role_is_used(self):
        self.assertEqual(self.project()['business_role'],'QA_admin_like')
        self.entry['description']=[];self.assertIsNone(self.project()['business_role'])
        self.entry['description']=['controlled QA_admin_like actor','ambiguous extra description']
        self.assertIsNone(self.project()['business_role'])
        self.entry['prospective_business_role']='employee_like'
        with self.assertRaisesRegex(ValueError,'closed_observed_public'):self.project()

    def test_registry_uid_mismatch_or_native_certificate_cannot_mint_LDAP_role(self):
        self.subject['identifier']='other-public-user'
        with self.assertRaisesRegex(ValueError,'LDAP_registry_identity'):self.project()
        self.subject['identifier']=self.entry['uid'];self.subject['kind']='certificate_sha256'
        with self.assertRaisesRegex(ValueError,'LDAP_registry_identity'):self.project()


if __name__=='__main__':unittest.main()
