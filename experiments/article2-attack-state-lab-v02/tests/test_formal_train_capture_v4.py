"""Software-only TRAIN orchestration failures, actor separation and ownership."""
import copy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import uuid

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB/'deployment/eve-ng-operator'), str(Path(__file__).resolve().parent)]
import formal_train_capture_v4 as capture
import formal_native_development_client_v4 as native
import test_formal_actor_provisioning_v4 as material_fixture


class FormalTRAINCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        material_fixture.FormalActorProvisioningTests.setUpClass()
        cls.materials = material_fixture.FormalActorProvisioningTests()
        cls.cohort = copy.deepcopy(cls.materials.plan)
        cls.train = sorted((c for c in cls.cohort['components'] if c['partition']=='train'), key=lambda c:c['planned_slot'])
        cls.number = {c['component_id']: i for i,c in enumerate(cls.train)}

    def recipe(self, root, plan_id):
        # Explicit SOFTWARE fixture with 154 acquisitions, not evidence of any
        # real reserved recipe, real source receipt, support or measured outcome.
        count = 5 if self.number[root['component_id']] < 10 else 4
        actor = next(a for a in root['actors'] if a['channel']=='native')
        background = next(a for a in root['actors'] if a['allocation_role']=='HTTP_background')
        slots = []
        for i in range(count):
            rid = uuid.uuid5(uuid.UUID(root['component_id']), 'software-slot-'+str(i))
            slots.append({'component_id':root['component_id'], 'subcapture_id':str(rid),
                'native_run_id':str(uuid.uuid5(rid,'native')), 'API_run_id':str(uuid.uuid5(rid,'API')),
                'native_actor_id':actor['actor_id'], 'native_actions':['inventory','remote_inventory','remote_read_fixture'],
                'native_interval_seconds':root['native_gap_s'], 'HTTP_background_actor_id':background['actor_id'],
                'HTTP_primary_actor_id':None, 'HTTP_primary_interval_seconds':None,'HTTP_primary_action_plan':None,
                'assigned_background_RPS':root['load_RPS'], 'prospective_role_candidate_only':'progression',
                'template':'software-only-three-operation-template', 'episode_id':str(rid),
                **{k:root[k] for k in ('capture_root_id','campaign_root_id','oracle_root_id')}})
        return {'component_id':root['component_id'],'partition':'train','subcaptures':slots,'subcapture_count':count}

    def manifest(self):
        return capture.build_train_manifest(self.cohort, component_recipe=self.recipe,
            plan_raw_sha256='a'*64, recipe_raw_sha256='b'*64, source_amendment_raw_sha256='c'*64)

    def validate(self, manifest):
        return capture.validate_train_manifest(manifest, cohort=self.cohort,
            component_recipe=self.recipe, plan_raw_sha256='a'*64)

    def policy(self):
        return {'row_Job_seconds':100, 'component_wall_seconds':645,
                'component_cleanup_reserve_seconds':120, 'per_row_disk_reserve_bytes':600*1024*1024,
                'minimum_free_after_component_bytes':1024*1024*1024}

    def success(self, slot):
        chain = {k:{'path':'software-'+k, 'sha256':'d'*64} for k in ('API','native')}
        return {'job':{'status':'completed','exit_code':0,'owned_local_job_empty':True,
                       'assigned_before_target_release':True,'timed_out':False},
                'value':{'status':capture.PASS_ROW,'formal_data':True,'partition':'train',
                         'both_genuine_factories_verified':True,'source_workers_and_clients_actual_exit_verified':True,
                         'original_component_id':slot['component_id'],'row':slot['TRAIN_row_number'],
                         'run_id':slot['subcapture_id'],'current_source_chain':chain},
                'job_ref':{'path':'software-job','sha256_raw':'d'*64},
                'result_ref':{'path':'software-result','sha256_raw':'e'*64}}

    def collect(self, dispatch, *, clock=lambda:0., boot=lambda:'software-boot'):
        return capture.collect_original_component(self.manifest()['components'][0], policy=self.policy(),
            initial_source_chain={'API':{'path':'initial-API','sha256_raw':'a'*64},
                                  'native':{'path':'initial-native','sha256_raw':'b'*64}},
            monotonic=clock,current_boot=boot,dispatch_row=dispatch)

    def test_only_original_TRAIN_roots_and_154_source_acquisitions_no_support_created(self):
        m=self.manifest();self.assertEqual(len(m['components']),36)
        self.assertEqual(sum(len(c['subcaptures']) for c in m['components']),154)
        self.assertFalse(m['actual_capture_performed']);self.assertFalse(m['labels_approved'])
        self.assertEqual(m['model_fits'],0)
        dev={c['component_id'] for c in self.cohort['components'] if c['partition']=='development'}
        self.assertTrue(dev.isdisjoint(c['component_id'] for c in m['components']))
        self.assertEqual(m['full_API_F_acquisitions'],154);self.assertEqual(m['endpoint_only_acquisitions'],0)

    def test_source_actor_graft_reslot_and_unqualified_endpoint_are_refused(self):
        original=self.manifest()
        changes=(lambda m:m['components'][0]['subcaptures'][0].update(native_actor_id=m['components'][1]['subcaptures'][0]['native_actor_id']),
                 lambda m:m['components'][0]['subcaptures'][0].update(TRAIN_row_number=99),
                 lambda m:m['components'][0]['subcaptures'][1].update(native_run_id=m['components'][0]['subcaptures'][0]['native_run_id']),
                 lambda m:m.update(full_API_F_acquisitions=36,endpoint_only_acquisitions=118),
                 lambda m:m['components'][0]['subcaptures'][0].update(native_interval_seconds=3),
                 lambda m:m['components'][0]['subcaptures'][0].update(native_actions=['inventory']*8),
                 lambda m:m['components'][0]['subcaptures'][0].update(assigned_background_RPS=999))
        for change in changes:
            m=copy.deepcopy(original);change(m)
            with self.subTest(change=change),self.assertRaises((ValueError,KeyError)):self.validate(m)

    def test_native_controller_uses_formal_holder_and_refuses_other_components(self):
        request=self.materials.request('train');bindings=self.materials.part_bindings('train')
        actor=next(a for a in request['actors'] if a['channel']=='native')
        row={'native_actor_id':actor['actor_id'],'native_profile_run_id':'software-only-run',
             'native_actions':['inventory','remote_inventory','remote_read_fixture'],
             'native_interval_seconds':2.02,'original_component_id':actor['component_id']}
        with patch.object(native,'FormalNativeDevelopmentClientV4',side_effect=lambda eve,r,wall,**kw:r):
            reservation=capture.formal_native_controller(native,None,self.cohort,request,bindings,row,'a'*64,None)
            self.assertIn('/lab02-corporate-formal-v4/',reservation.credentials_directory)
            self.assertIn('/train/',reservation.credentials_directory)
            self.assertEqual(reservation.actions,tuple(row['native_actions']))
            with self.assertRaises(ValueError):
                capture.formal_native_controller(native,None,self.cohort,request,bindings,
                    dict(row,original_component_id='foreign-component'),'a'*64,None)
            dev=next(a for c in self.cohort['components'] if c['partition']=='development' for a in c['actors'] if a['channel']=='native')
            with self.assertRaises(ValueError):
                capture.formal_native_controller(native,None,self.cohort,request,bindings,
                    dict(row,native_actor_id=dev['actor_id']),'a'*64,None)

    def test_no_default_watchdog_or_economic_proposal_can_authorize_full_capture(self):
        p=self.policy();review={'kind':'ROOT_actual_joint_F_I_TRAIN_execution_capacity_review_v1',
             'status':'ROOT_REVIEWED_capacity_not_accuracy','selected_policy':p,
             'full_API_F_each_native_subcapture':True,'maximum_actual_joint_row_elapsed_seconds':80.}
        capture.validate_execution_policy(p,review,maximum_component_rows=5)
        for policy in ({},dict(p,row_Job_seconds=True),dict(p,component_wall_seconds=400),
                       dict(p,per_row_disk_reserve_bytes=1024)):
            with self.subTest(policy=policy),self.assertRaises(ValueError):
                capture.validate_execution_policy(policy,dict(review,selected_policy=policy),maximum_component_rows=5)
        with self.assertRaises(ValueError):
            capture.validate_execution_policy(p,dict(review,status='UNMEASURED_1530_PROPOSAL'),maximum_component_rows=5)

    def test_source_or_owned_exit_HOLD_stops_before_next_slot_and_preserves_reported_chain(self):
        calls=[]
        def dispatch(slot,chain):
            calls.append(slot['TRAIN_row_number']);value=self.success(slot)
            if len(calls)==2:value['value']['source_workers_and_clients_actual_exit_verified']=False
            return value
        result=self.collect(dispatch)
        self.assertEqual(result['status'],'HOLD');self.assertEqual(len(calls),2)
        self.assertEqual(len(result['reported_rows_including_HOLD']),2)
        self.assertEqual(result['last_reported_source_chain']['API']['path'],'software-API')
        self.assertEqual(result['independent_original_components'],0)

    def test_local_process_success_cannot_replace_genuine_factories_or_TRAIN_metadata(self):
        for key,value in [('both_genuine_factories_verified',False),('partition','development'),
                          ('formal_data',False),('API_thread_unresolved',True)]:
            calls=[]
            def dispatch(slot,chain):
                calls.append(slot);r=self.success(slot);r['value'][key]=value;return r
            with self.subTest(key=key):
                self.assertEqual(self.collect(dispatch)['status'],'HOLD');self.assertEqual(len(calls),1)
        def boolean_exit(slot,chain):
            r=self.success(slot);r['job']['exit_code']=False;return r
        self.assertEqual(self.collect(boolean_exit)['status'],'HOLD')

    def test_original_result_slot_graft_is_HOLD_despite_source_exit_success(self):
        calls=[]
        def dispatch(slot,chain):
            calls.append(slot);r=self.success(slot);r['value']['run_id']='other-source-session';return r
        self.assertEqual(self.collect(dispatch)['status'],'HOLD');self.assertEqual(len(calls),1)

    def test_component_deadline_and_boot_are_not_reset_between_rows(self):
        now=[0.];calls=[]
        def dispatch(slot,chain):
            calls.append(slot);now[0]+=420;return self.success(slot)
        result=self.collect(dispatch,clock=lambda:now[0])
        self.assertEqual(result['status'],'HOLD');self.assertEqual(len(calls),2)
        self.assertEqual(result['component_start_monotonic_seconds'],0.)
        self.assertEqual(result['component_deadline_monotonic_seconds'],645.)
        boot=['software-old'];calls.clear()
        def reboot(slot,chain):
            calls.append(slot);boot[0]='software-new';return self.success(slot)
        self.assertEqual(self.collect(reboot,boot=lambda:boot[0])['status'],'HOLD');self.assertEqual(len(calls),1)

    def test_exact_same_child_required_separate_child_counts_cannot_be_stitched(self):
        slot=self.manifest()['components'][0]['subcaptures'][0];row=capture.execution_row(slot)
        result={'native_feasibility':{'internal_child_sessions':[{'inventory_count':1,'read_count':1}]},
                'actual_source_overlap':{'all_native_activity_inside_positive_background_extent':True,
                    'background_load_inside_actual_native_activity_interval':{'definitely_inside_source_event_count':1}}}
        capture.require_template_observed(result,row)
        split=copy.deepcopy(result);split['native_feasibility']['internal_child_sessions']=[{'inventory_count':1,'read_count':0},{'inventory_count':0,'read_count':1}]
        with self.assertRaises(ValueError):capture.require_template_observed(split,row)
        self.assertFalse(result['held_or_twin_is_extra_independence'])

    def test_successful_subcaptures_count_one_component_and_never_approve_labels(self):
        result=self.collect(lambda slot,chain:self.success(slot))
        self.assertEqual(result['status'],capture.PASS_COMPONENT)
        self.assertEqual(result['independent_original_components'],1)
        self.assertEqual(len(result['reported_rows_including_HOLD']),5)
        self.assertFalse(result['phase_labels_approved']);self.assertEqual(result['model_fits'],0)

    def test_background_only_row_retains_absent_primary_instead_of_fabricating_plan(self):
        slot=self.manifest()['components'][0]['subcaptures'][0]
        row=capture.execution_row(slot)
        self.assertIsNone(row['HTTP_primary_actor_id'])
        self.assertIsNone(row['HTTP_primary_gap_seconds'])
        self.assertIsNone(row['HTTP_primary_action_plan'])

    def test_publication_and_other_provenance_survive_rotations_changed_authority_HOLD(self):
        component=self.manifest()['components'][0]
        initial={'API':{'path':'original-API','sha256_raw':'a'*64},
                 'native':{'path':'original-native','sha256_raw':'b'*64},
                 'publication':{'path':'original-authority','sha256_raw':'c'*64},
                 'material_receipt_sha256_raw':'f'*64}
        def dispatch(slot,chain):
            self.assertEqual(chain['publication'],initial['publication'])
            self.assertEqual(chain['material_receipt_sha256_raw'],'f'*64)
            result=self.success(slot);result['value']['current_source_chain']['publication_sha256_raw']='c'*64
            return result
        result=capture.collect_original_component(component,policy=self.policy(),initial_source_chain=initial,
            monotonic=lambda:0.,current_boot=lambda:'software-boot',dispatch_row=dispatch)
        self.assertEqual(result['status'],capture.PASS_COMPONENT)
        self.assertEqual(result['last_reported_source_chain']['publication'],initial['publication'])
        self.assertEqual(result['last_reported_source_chain']['material_receipt_sha256_raw'],'f'*64)
        calls=[]
        def changed(slot,chain):
            calls.append(slot);r=self.success(slot);r['value']['current_source_chain']['publication_sha256_raw']='0'*64
            return r
        result=capture.collect_original_component(component,policy=self.policy(),initial_source_chain=initial,
            monotonic=lambda:0.,current_boot=lambda:'software-boot',dispatch_row=changed)
        self.assertEqual(result['status'],'HOLD');self.assertEqual(len(calls),1)
        self.assertEqual(result['last_reported_source_chain'],initial)

    def test_only_complete_component_can_continue_or_receive_explicit_between_component_renewal(self):
        old={k:{'path':'old-'+k,'sha256_raw':'a'*64}for k in('API','native','publication')}
        old['material_receipt_sha256_raw']='m'*64
        ref={'path':'software-previous-checkpoint','sha256_raw':'d'*64}
        old_review={'path':'software-old-review','sha256_raw':'b'*64}
        new_review={'path':'software-new-review','sha256_raw':'c'*64}
        previous={'kind':'actual_original_TRAIN_F_I_component_checkpoint_v1','status':capture.PASS_COMPONENT,
            'component_number':1,'manifest_sha256_raw':'e'*64,'runner_sha256_raw':'f'*64,
            'request_sha256_raw':'1'*64,'bindings_sha256_raw':'2'*64,'ROOT_review':old_review,
            'last_reported_source_chain':old}
        args=dict(previous_reference=ref,component_number=2,manifest_sha256='e'*64,runner_sha256='f'*64,
            request_sha256='1'*64,bindings_sha256='2'*64,ROOT_review=old_review,initial_source_chain=old)
        self.assertEqual(capture.continuation_source_chain(previous,**args),old)
        new={k:{'path':'new-'+k,'sha256_raw':'3'*64}for k in('API','native','publication')}
        new['material_receipt_sha256_raw']='m'*64
        args.update(ROOT_review=new_review,initial_source_chain=new)
        with self.assertRaises(ValueError):capture.continuation_source_chain(previous,**args)
        renewal={'kind':'ROOT_reviewed_between_complete_TRAIN_components_source_renewal_v1',
            'status':'ROOT_REVIEWED_new_actual_epochs_no_in_row_extension','previous_complete_checkpoint':ref,
            'previous_ROOT_review':old_review,'manifest_sha256_raw':'e'*64,'request_sha256_raw':'1'*64,
            'bindings_sha256_raw':'2'*64,'new_actual_source_chain':new,
            'original_components_actors_actions_and_minima_changed':False,'automatic_renewal_or_HOLD_retry':False}
        self.assertEqual(capture.continuation_source_chain(previous,**args,renewal_review=renewal),new)
        for bad in (dict(previous,status='HOLD'),dict(previous,request_sha256_raw='0'*64),dict(previous,component_number=2)):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                capture.continuation_source_chain(bad,**args,renewal_review=renewal)


if __name__=='__main__':unittest.main()
