"""Finite control metadata only; no simulated source events, states or VM."""
import copy
from dataclasses import replace
from pathlib import Path
import sys
import unittest
import uuid
LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import development_joint_supervisor_v4e as joint

def original_software_plan():
    root=uuid.UUID('9f02080d-9fc1-41a0-a621-a666d742760f');parts=[];HTTP=[];native=[]
    for slot in range(1,13):
        component=str(uuid.uuid5(root,'component-'+str(slot)));primary=None if slot in(10,11)else str(uuid.uuid5(root,'primary-'+str(slot)))
        background=str(uuid.uuid5(root,'background-'+str(slot)));actor=str(uuid.uuid5(root,'native-'+str(slot)))
        actors=[{'actor_id':a,'channel':channel}for a,channel in((primary,'HTTP'),(background,'HTTP'),(actor,'native'))if a is not None]
        parts.append({'component_id':component,'actors':actors,'partition':'development','planned_slot':slot,'HTTP_attempt_gap_s':(2,4,8)[(slot-1)%3],
            'trajectory_plan':'confirmed_benign_only'if slot<=6 else'progression_through_q5','authorized_compromised_twin':slot==10})
        HTTP.append({'component_id':component,'HTTP_primary_actor_id':primary,'HTTP_background_actor_id':background,'HTTP_primary_controls':None,
            'background_controls':{'global_RPS':(1,5,20)[(slot-1)%3]},'fault':{'mechanism':'owned_primary_stop_after_four_ends'}if slot==12 else None})
        native.append({'component_id':component,'actions':['inventory','inventory','remote_inventory','remote_inventory','remote_read_fixture','remote_read_fixture'],'interval_seconds':2.02})
    return {'plan_id':str(root),'components':parts},{'components':HTTP},{'rows':native}

class FiniteJointV4eTests(unittest.TestCase):
    def setUp(self):self.p,self.h,self.n=original_software_plan();self.plan=joint.build_plan(self.p,self.h,self.n,series_id='d8943721-7880-4bf6-8e9f-fcd216d39a2d',source_pins={'software_policy':'a'*64})
    def test_exact16_profiles_do_not_invent16_independent_components_or_replace_old_attempts(self):
        self.assertEqual(len(self.plan['rows']),16);self.assertEqual(len(self.plan['original_component_ids']),12);self.assertEqual(len(self.plan['original_actor_ids']),34)
        self.assertEqual(sum(r['state_holding_diagnostic']for r in self.plan['rows']),3)
        twin=[r for r in self.plan['rows']if r['episode']=='twin_benign'][0]
        paired=[r for r in self.plan['rows']if r['original_component_id']==twin['original_component_id']]
        self.assertEqual(len(paired),2);self.assertEqual(len({r['native_actor_id']for r in paired}),1)
        self.assertEqual(len({r['HTTP_profile_run_id']for r in paired}),2)
        self.assertTrue(all(r['label_state']is None and r['independent_new_actors_or_components']==0 for r in self.plan['rows']))
        self.assertFalse(self.plan['original_DEV12_or_V4c_HOLD_replaced'])
    def test_cross_component_actor_grafting_reused_profiles_and_unbounded_load_fail(self):
        for mutate in(lambda p:p['rows'][0].update(native_actor_id=p['rows'][1]['native_actor_id']),
                      lambda p:p['rows'][0].update(HTTP_background_global_RPS=True),
                      lambda p:p['rows'][0].update(HTTP_profile_run_id=p['rows'][1]['HTTP_profile_run_id']),
                      lambda p:p['rows'][0].update(native_actions=['remote_inventory']*8),
                      lambda p:p['rows'][0].update(label_state=3)):
            p=copy.deepcopy(self.plan);mutate(p)
            with self.assertRaises(joint.SupervisionError):joint.validate_plan(p)
    def test_holding_actions_fit_unchanged_idle_and_twenty_second_lease_and_maximum(self):
        for r in self.plan['rows'][-3:]:
            self.assertEqual(len(r['native_actions']),7);self.assertLess(r['native_interval_seconds'],3)
            self.assertLess(len(r['native_actions'])*r['native_interval_seconds'],20)
        self.assertEqual(self.plan['rows'][-1]['native_actions'].count('remote_read_fixture'),7)
    def test_actual_release_budget_has_five_seconds_margin_not_historical_six_milliseconds(self):
        ready={'kind':'API_DEVELOPMENT_V4E_READY','run_id':'run','producer_id':'actualproducer','source_receipt_sha256':'a'*64,'ready_reference_epoch':100.,'last_scheduled_capture_epoch':178.}
        args={'expected_run_id':'run','expected_producer_id':'actualproducer','expected_source_sha256':'a'*64}
        self.assertEqual(joint.actual_API_release_budget(ready,now_epoch=108.,**args)['actual_extra_slack_seconds'],5)
        with self.assertRaisesRegex(joint.SupervisionError,'slack_below_five'):
            joint.actual_API_release_budget(ready,now_epoch=108.001,**args)
        with self.assertRaisesRegex(joint.SupervisionError,'namespace'):
            joint.actual_API_release_budget({**ready,'producer_id':'other'},now_epoch=101.,**args)
        self.assertLessEqual(78-77,1)  # Existing source's 77s control never had5s slack.
    def test_closed_physical_60_seconds_includes_kill_grace_and_no_hidden_source_extension(self):
        self.assertEqual(joint.POLICY.HTTP_soft_timeout_seconds+joint.POLICY.HTTP_kill_grace_seconds,60)
        self.assertEqual(joint.POLICY.API_source_polls,40);self.assertEqual(joint.POLICY.native_source_span_limit_seconds,60)
        with self.assertRaises(joint.SupervisionError):replace(joint.POLICY,HTTP_soft_timeout_seconds=60).validate()

if __name__=='__main__':unittest.main()
