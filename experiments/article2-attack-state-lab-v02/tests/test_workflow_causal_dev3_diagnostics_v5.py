"""Pure counterexamples; synthetic exact Root QPC only, no actual GT/data."""
import copy
import importlib.util
from pathlib import Path
import unittest

P=Path(__file__).resolve().parents[1]/'deployment/corporate-services-v4/workflow_causal_dev3_diagnostics_v5.py'
s=importlib.util.spec_from_file_location('SOFTWARE_DEV3_exact_interval_diagnostics',P)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

def plan(ids=('w',),offsets=(0,1,2,3,4)):
    return {'tasks':[{'workflow_instance_id':wid,'operation_instance_id':wid+'-op',
        'BEGIN_RELEASE_offset_ns':999,'publish_END_ACK':True}for wid in ids],
        'registered_tick_offsets_ns':list(offsets)}
def bounds(p,begin=None,end=None):
    return {t['workflow_instance_id']:{'operation_instance_id':t['operation_instance_id'],
        'begin_QPC_ns':copy.deepcopy(begin),'end_QPC_ns':copy.deepcopy(end)}for t in p['tasks']}
def derive(p,b,*,Q0=0,complete=True):
    return m.derive(p,Q0_ns=Q0,bounds=b,roster_complete=complete,custody_review_ref='SOFTWARE-independent-review')
def values(result):return [r['value']for r in result['registered_tick_rows']]

class DEV3IntervalCounterexamples(unittest.TestCase):
    def test_large_integer_ns_adjacency_and_half_open_right_boundary_remain_exact(self):
        anchor=2**60;p=plan();b=bounds(p,[anchor+1,anchor+1],[anchor+3,anchor+3]);before=copy.deepcopy((p,b))
        result=derive(p,b,Q0=anchor)
        self.assertEqual(values(result),[0,1,1,0,0])
        times=[r['scheduled_QPC_ns']for r in result['registered_tick_rows']]
        self.assertEqual(times,[anchor+i for i in range(5)])
        self.assertTrue(all(type(t)is int for t in times));self.assertEqual((p,b),before)

    def test_uncertain_boundaries_and_overlap_never_use_midpoints(self):
        p=plan(offsets=range(9));b=bounds(p,[2,4],[6,8])
        self.assertEqual(values(derive(p,b)),[0,0,None,None,1,1,None,None,0])
        b=bounds(p,[4,6],[5,7]);self.assertEqual(values(derive(p,b)),[0,0,0,0,None,None,None,0,0])
        with self.assertRaisesRegex(ValueError,'end_definitely_before_begin'):derive(p,bounds(p,[8,9],[5,6]))

    def test_missing_BEGIN_END_and_planned_offsets_do_not_fill_truth(self):
        p=plan(offsets=range(7))
        self.assertEqual(values(derive(p,bounds(p))),[None]*7)
        self.assertEqual(values(derive(p,bounds(p,[2,2],None))),[0,0,None,None,None,None,None])
        self.assertEqual(values(derive(p,bounds(p,None,[4,5]))),[None,None,None,None,None,0,0])
        p['tasks'][0]['BEGIN_RELEASE_offset_ns']=0;p['tasks'][0]['publish_END_ACK']=False
        self.assertEqual(values(derive(p,bounds(p))),[None]*7)

    def test_one_definitely_active_instance_ORs_over_another_unknown(self):
        p=plan(ids=('a','b'),offsets=(0,2,6));b=bounds(p)
        b['a'].update(begin_QPC_ns=[1,1],end_QPC_ns=[5,5])
        result=derive(p,b);self.assertEqual(values(result),[None,1,None])
        self.assertEqual([r['value']for r in result['registered_tick_rows'][1]['instances']],[1,None])
        self.assertTrue(result['registered_tick_rows'][1]['known'])

    def test_incomplete_roster_keeps_positive_but_cannot_supply_negatives(self):
        p=plan(offsets=(0,2,6));b=bounds(p,[1,1],[5,5])
        result=derive(p,b,complete=False);self.assertEqual(values(result),[None,1,None])
        self.assertEqual(result['dense_250ms_grid'],{'registered':3,'known_present':1,'known_absent':0,'unknown':2})
        self.assertEqual(values(derive(p,b,complete=True)),[0,1,0])

    def test_all_dense_ticks_and_only_predefined_two_second_subset_are_retained(self):
        NS=1000000000;p=plan(offsets=[i*250000000 for i in range(1,26)])
        result=derive(p,bounds(p,[NS,NS],[3*NS,3*NS]),Q0=0)
        self.assertEqual(len(result['registered_tick_rows']),25)
        self.assertEqual(result['fixed_2s_subset'],{'registered':3,'known_present':1,'known_absent':2,'unknown':0})
        self.assertEqual(result['per_instance']['w']['original_ticks_definitely_inside'],8)
        self.assertEqual(next(r['value']for r in result['registered_tick_rows']if r['scheduled_offset_ns']==3*NS),0)

    def test_per_instance_operation_identity_and_entire_roster_are_checked(self):
        p=plan(ids=('a','b'));b=bounds(p,[1,1],[3,3]);b['a']['operation_instance_id']='b-op'
        with self.assertRaisesRegex(ValueError,'stable_operation_identity_differs'):derive(p,b)
        with self.assertRaisesRegex(ValueError,'retain_every_registered'):derive(p,{'a':bounds(p)['a']})
        # bool==1 must not masquerade as a stable operation identifier.
        p=plan();p['tasks'][0]['operation_instance_id']=True;b=bounds(p);b['w']['operation_instance_id']=1
        with self.assertRaises(ValueError):derive(p,b)

    def test_nonfinite_boolean_or_noninteger_times_and_roster_values_refuse(self):
        p=plan();b=bounds(p,[1,1],[3,3])
        for bad in(True,1.0,float('nan'),float('inf')):
            with self.subTest(anchor=repr(bad)),self.assertRaises(ValueError):derive(p,b,Q0=bad)
        for bad in(True,float('nan'),float('inf'),1.0):
            bad_bounds=bounds(p,[bad,2],[3,3])
            with self.subTest(bound=repr(bad)),self.assertRaises(ValueError):derive(p,bad_bounds)
        bad_plan=plan(offsets=(False,1))
        with self.assertRaises(ValueError):derive(bad_plan,b)
        with self.assertRaises(ValueError):derive(p,b,complete=1)

if __name__=='__main__':unittest.main(verbosity=2)
