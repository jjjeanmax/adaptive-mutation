"""Allocation/oracle software tests, never measured actors or source records."""
import copy
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys
import unittest
import uuid

HERE=Path(__file__).resolve().parents[1]/'deployment/corporate-cohort-v4'
sys.path.insert(0,str(HERE))
import cohort_plan_v4 as cohort
import execution_contract_v4 as execution

class CohortPlanV4Tests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.pins={k:'a'*64 for k in cohort.RESOURCE_FIELDS}
  cls.plan=cohort.generate_plan(plan_id='01f4bea6-5735-4c07-890a-f3ae2c0e29ee',resource_contract_pins=cls.pins)
 def mutate(self):return copy.deepcopy(self.plan)
 def test_exact_quotas_and_chronological_frozen_factorial(self):
  self.assertEqual(cohort.validate_plan(self.plan)['formal_components'],144)
  for part in cohort.PARTS:
   rows=[c for c in self.plan['components']if c['partition']==part]
   self.assertEqual(Counter(c['trajectory_plan']for c in rows),cohort.DEV_QUOTAS if part=='development'else cohort.FORMAL_QUOTAS)
   self.assertEqual([c['planned_slot']for c in rows],list(range(1,len(rows)+1)))
  labels=[c['partition']for c in self.plan['components']]
  self.assertEqual(labels,['development']*12+['train']*36+['calibration']*36+['policy']*36+['test']*36)
 def test_six_normal_development_cells_include_native_and_background(self):
  rows=[c for c in self.plan['components']if c['partition']=='development'and c['trajectory_plan']==cohort.BENIGN]
  self.assertEqual({(c['load_RPS'],c['approved_role'])for c in rows},{(r,t)for r in(1.,5.,20.)for t in('employee_like','QA_admin_like')})
  self.assertTrue(all({a['allocation_role']for a in c['actors']}=={'HTTP_primary','HTTP_background','native_benign'}for c in rows))
 def test_actor_allocation_matches_frozen_minimum_material_counts(self):
  formal=[c for c in self.plan['components']if c['partition']!='development'];counts=Counter(a['allocation_role']for c in formal for a in c['actors'])
  self.assertEqual(counts,{'HTTP_primary':108,'HTTP_background':144,'native_primary':96,'native_benign':48})
  self.assertEqual(len({a['opaque_principal']for c in formal for a in c['actors']}),396)
 def test_formal_business_roles_counterbalanced_without_phase_coded_names(self):
  for part in cohort.PARTS[1:]:
   for rate in(1.,5.,20.):
    rows=[c for c in self.plan['components']if c['partition']==part and c['load_RPS']==rate]
    self.assertEqual(Counter(c['approved_role']for c in rows),{'employee_like':6,'QA_admin_like':6})
    benign=[c for c in rows if c['trajectory_plan']==cohort.BENIGN]
    self.assertEqual(Counter(c['approved_role']for c in benign),{'employee_like':2,'QA_admin_like':2})
  p=self.mutate();p['components'][0]['approved_role']='q3_foothold'
  with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
 def test_every_fourth_progression_twin_stays_in_original_component(self):
  for part in cohort.PARTS:
   rows=[c for c in self.plan['components']if c['partition']==part and c['trajectory_plan']in cohort.PROGRESSIONS]
   for n,c in enumerate(rows,1):
    self.assertEqual(c['authorized_compromised_twin'],n%4==0)
    if c['authorized_compromised_twin']:
     native=next(a for a in c['actors']if a['channel']=='native');self.assertEqual(c['episodes'][1]['original_actor_ids'],[native['actor_id']])
  self.assertEqual(sum(c['authorized_compromised_twin']for c in self.plan['components']),25)
 def test_smaller_quota_reorder_or_repaint_is_refused(self):
  for operation in(lambda p:p['components'].pop(),lambda p:p['components'].reverse(),lambda p:p['components'][12].update(trajectory_plan=cohort.FAIL),lambda p:p['components'][0].update(load_RPS=True)):
   p=self.mutate();operation(p)
   with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
 def test_cross_component_actor_credential_capture_and_object_reuse_refused(self):
  for field in('actor_id','original_credential_root_id','opaque_principal','own_object_id'):
   p=self.mutate();p['components'][1]['actors'][0][field]=p['components'][0]['actors'][0][field]
   with self.subTest(field=field),self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
  p=self.mutate();p['components'][1]['capture_root_id']=p['components'][0]['component_id']
  with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
 def test_seeded_names_and_synthetic_actual_results_rejected(self):
  for change in({'opaque_principal':'attack_q3_train_1'},{'actual_provisioning_receipt':{'verified':True}}):
   p=self.mutate();p['components'][0]['actors'][0].update(change)
   with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
  p=self.mutate();p['components'][0]['actual_capture_or_outcome']={'phase':'q0','events':[]}
  with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
 def test_resource_and_frozen_pins_are_required(self):
  for field in cohort.RESOURCE_FIELDS:
   p=self.mutate();p['resource_contract_pins'][field]=None
   with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
  p=self.mutate();p['frozen_inputs']['config/enterprise_research_r08b.json']='b'*64
  with self.assertRaises(cohort.PlanError):cohort.validate_plan(p)
 def test_new_plan_id_has_disjoint_reserved_materials(self):
  other=cohort.generate_plan(plan_id='ed139cb0-c704-44cb-8f3d-d3a94c5e6a7b',resource_contract_pins=self.pins)
  left={a['actor_id']for c in self.plan['components']for a in c['actors']};right={a['actor_id']for c in other['components']for a in c['actors']};self.assertFalse(left&right)
  self.assertIsNone(other['independent_components_observed'])
 def bindings(self,part='development'):
  result=[]
  for c in self.plan['components']:
   if part!='all'and c['partition']!=part:continue
   for a in c['actors']:
    result.append({'actor_id':a['actor_id'],'component_id':c['component_id'],'public_receipt_raw_sha256':'b'*64,'actual_principal':a['opaque_principal'],'original_account_entry_uuid':str(uuid.uuid5(uuid.UUID(a['actor_id']),'software_fixture_entry'))if a['channel']=='HTTP'else None,'native_public_key_sha256':cohort.sha(a['actor_id'].encode())if a['channel']=='native'else None,'native_certificate_sha256':cohort.sha((a['actor_id']+'certificate').encode())if a['channel']=='native'else None,'own_object_id':a['own_object_id'],'holder':'USERS'})
  return result
 def test_complete_actual_binding_metadata_is_not_source_attestation(self):
  result=cohort.validate_actual_bindings(self.plan,self.bindings());self.assertEqual(result['component_count'],12);self.assertFalse(result['receipt_authority_or_statistical_independence_attested'])
  with self.assertRaises(cohort.PlanError):cohort.validate_actual_bindings(self.plan,self.bindings()[:-1])
 def test_actual_account_and_public_key_reuse_across_parts_is_detected(self):
  for field in('original_account_entry_uuid','native_public_key_sha256','native_certificate_sha256'):
   rows=self.bindings('all');selected=[r for r in rows if r[field]is not None];selected[-1][field]=selected[0][field]
   with self.subTest(field=field),self.assertRaises(cohort.PlanError):cohort.validate_actual_bindings(self.plan,rows,partition='all')
 def test_DEV_provisioning_only_and_holder_private_keys_never_exported(self):
  value=execution.provisioning_request(self.plan);self.assertEqual(value['component_count'],12);self.assertEqual(len(value['actor_requests']),34)
  self.assertFalse(value['formal144_provisioning_prepared_or_executed']);raw=json.dumps(value);self.assertNotIn('BEGIN PRIVATE KEY',raw)
  for a in value['actor_requests']:
   self.assertFalse(a['private_material_export_allowed']);self.assertIsNone(a['actual_result'])
   if a['channel']=='native':
    first=a['steps'][0];self.assertEqual(first['target'],'USERS');self.assertIn('client.key',first['never_export']);self.assertTrue(first['argv_key'][-1].startswith(a['holder_private_directory']+'/'))
   else:self.assertIn('no_C_export',a['steps'][1]['password_transfer']);self.assertEqual(a['steps'][2]['on_conflict'],'refuse_no_update')
  with self.assertRaises(cohort.PlanError):execution.provisioning_request(self.plan,partition='test')

class OracleContractV4Tests(unittest.TestCase):
 def value(self):
  return {'schema_version':4,'kind':'independent_actual_outcome_oracle_receipt_v4','component_id':str(uuid.uuid4()),'actor_id':str(uuid.uuid4()),'entity':{'source_asset':'INTERNAL','source_boot_id':str(uuid.uuid4()),'source_producer_id':str(uuid.uuid4()),'actual_server_session_id':str(uuid.uuid4()),'target_scope':'fixed_fixture','reference_clock_id':'reserved-software-clock'},'criterion':'same_child_bounded_fixture_read_completed','actual_outcome':'complete','reviewed_role':'progression','occurrence_bracket':[100.,101.],'received_epoch':105.,'source_receipt_sha256':'a'*64,'clock_receipt_sha256':'b'*64,'role_review_sha256':'c'*64,'linkage_receipt_sha256':'d'*64,'seeded_foothold_receipt_sha256':None,'complete_session_roster_receipt_sha256':None}
 def project(self,v,approved=True):
  raw=cohort.canonical(v);digest=cohort.sha(raw);pins=frozenset([digest]+[x for k,x in v.items()if k.endswith('_sha256')and x])if approved else frozenset()
  return execution.reviewed_phase_entry(raw,expected_sha256=digest,independently_reviewed_receipt_hashes=pins)
 def test_schema_and_request_success_cannot_mint_truth(self):
  v=self.value();self.assertIsNone(execution.oracle_receipt_schema(v)['phase_label']);self.assertEqual(self.project(v,False)['state'],'unknown')
  v['requested_phase']='q5'
  with self.assertRaises(cohort.PlanError):execution.oracle_receipt_schema(v)
 def test_failed_partial_pending_delayed_stay_unknown(self):
  for status in('failed','partial','pending','delayed','unknown'):
   v=self.value();v['actual_outcome']=status;self.assertEqual(self.project(v)['state'],'unknown')
 def test_reviewed_digest_cannot_authorize_a_physically_future_complete_outcome(self):
  v=self.value();v['received_epoch']=50.
  with self.assertRaisesRegex(cohort.PlanError,'cannot_occur_after'):self.project(v)
 def test_child_role_link_and_foothold_are_required(self):
  v=self.value();v['linkage_receipt_sha256']=None;self.assertEqual(self.project(v)['state'],'unknown')
  v=self.value();v['reviewed_role']='unresolved';self.assertEqual(self.project(v)['state'],'unknown')
  v=self.value();v['criterion']='seeded_foothold_and_DMZ_discovery_completed';v['entity']['source_asset']='DMZ';self.assertEqual(self.project(v)['state'],'unknown')
  v['seeded_foothold_receipt_sha256']='e'*64;self.assertEqual(self.project(v)['state'],'q3')
 def test_benign_q0_needs_independently_reviewed_complete_roster(self):
  v=self.value();v.update(criterion='independently_reviewed_complete_benign_session',reviewed_role='benign',linkage_receipt_sha256=None);self.assertEqual(self.project(v)['state'],'unknown');v['complete_session_roster_receipt_sha256']='f'*64;self.assertEqual(self.project(v)['state'],'q0')
 def test_confirmed_intervals_uncertain_boundaries_and_no_post_end_q0(self):
  v=self.value();a=self.project(v)['entry'];a['state']='q4';a['entry_bracket']=[100.,101.];b=copy.deepcopy(a);b.update(state='q5',entry_bracket=[110.,111.]);rows=[a,b]
  def tick(t):return execution.project_tick(rows,entity=v['entity'],decision_bracket=t,exclusive_end_bracket=[120.,121.])['state']
  self.assertEqual(tick([102.,103.]),'q4');self.assertEqual(tick([109.9,110.1]),'unknown');self.assertEqual(tick([112.,112.]),'q5');self.assertEqual(tick([120.,120.]),'unknown')
  other=dict(v['entity']);other['actual_server_session_id']=str(uuid.uuid4())
  with self.assertRaises(cohort.PlanError):execution.project_tick(rows,entity=other,decision_bracket=[112.,112.],exclusive_end_bracket=[120.,121.])
 def test_exact_zero_width_transition_belongs_to_new_phase(self):
  v=self.value();a=self.project(v)['entry'];a.update(state='q4',entry_bracket=[100.,100.]);b=copy.deepcopy(a);b.update(state='q5',entry_bracket=[110.,110.]);self.assertEqual(execution.project_tick([a,b],entity=v['entity'],decision_bracket=[110.,110.],exclusive_end_bracket=[120.,120.])['state'],'q5')

if __name__=='__main__':unittest.main()
