"""Passive numerical checks, no private records required."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import depth220 as d


def call(t, target='x', path='/', lane='k'):
    return dict(server_session_before_id=lane, server_session_after_id=lane,
                received_s=t, target=target, method='GET', status=200,
                path=path, session_quality='anonymous_session')


def last(calls, hidden=(), omit=False):
    return d.prefix(calls,[j in hidden for j in range(len(calls))],
                    [0]*len(calls),[3]*len(calls),omit)[-1]


class Selection(unittest.TestCase):
    def test_strict_before_a_and_same_lane(self):
        before = [call(0),call(.1)]
        final = [call(1),call(1.25,'y')]
        self.assertFalse(last(before+final)[1])
        self.assertTrue(last(before+[call(.5)]+final)[1])
        for extra in (call(.2,lane='other'),call(1,target='y')):
            self.assertFalse(last(before+[extra]+final)[1])
        self.assertIsNone(last([call(1),call(1,'y')])[0])
        self.assertIsNone(last([call(1),call(1.250001,'y')])[0])

    def test_hidden_object_does_not_leak(self):
        a,b = call(0),call(.1,'y','one')
        other = dict(b,path='two',status=401,session_quality='authenticated_session')
        self.assertEqual(last([a,b],[1]),last([a,other],[1]))
        self.assertEqual(last([a,b],omit=True),last([a,other],omit=True))
        self.assertNotEqual(last([a,b]),last([a,other]))
        self.assertIsNone(last([a,b],[0])[0])
        self.assertIsNone(last([call(0,path='hidden'),call(.05),b],[0])[0])
        self.assertIsNotNone(last([call(0,path='hidden'),call(.05),b])[0])

    def test_current_outcome_and_later_input_do_not_leak(self):
        a,b = call(0),call(.1,'y')
        other = dict(b,status=404,server_session_after_id='changed')
        self.assertEqual(last([a,b]),last([a,other]))
        result = d.prefix([a,other,call(.2)],[False]*3,[0]*3,[3]*3)
        self.assertEqual(result[1],last([a,b]))

    def test_equal_keys_and_exchange(self):
        first = d.Sample('f','p',0,('x',False,0,3),True,3,1,False,('strict',),False)
        routine = first._replace(first=(),q=0,routine=True,deep=False)
        self.assertEqual(d.describe(first,False),d.describe(routine,False))
        self.assertNotEqual(d.describe(first,True),d.describe(routine,True))
        self.assertEqual(d.describe(first,True,True),d.describe(routine,True))
        x = d.swaps([(first,2,3),(routine,3,2)],'strict')
        self.assertEqual((x['pairs'],x['changed'],x['first_hit'],x['swapped_hit'],
                          x['swapped_excluded']),(1,1,1,0,1))
        self.assertFalse(d.swaps([(first,2,3),(routine,3,2)],'ordered'))

    def test_budget_and_fixed_exclusion(self):
        first = d.Sample('f','p',0,('x',False,0,1),True,1,1,False,('strict',),False)
        routine = first._replace(first=(),q=0,routine=True,deep=False)
        self.assertEqual(d.ceil([first,routine],'strict',False)['ceiling_single_A_only'],0)
        free = d.ceil([first,routine],'strict',True)
        self.assertEqual(free['ceiling_single_A_only'],1)
        self.assertEqual(free['ceiling_single_A_keep_exclusions'],0)


class ArchiveAggregates(unittest.TestCase):
    def test_counters_and_first_views(self):
        doc = json.loads((d.HERE/'summary.json').read_bytes())
        self.assertEqual(doc['pins']['depth220.py'],d.digest(d.HERE/'depth220.py'))
        self.assertFalse(doc['passed'])
        for result in doc['results'].values():
            for record in result['evaluation'].values():
                counts = record['counts']
                self.assertEqual(counts['all']['n'],6088)
                for tag in ('strict','ordered'):
                    self.assertEqual(counts[tag]['n'],28)
                for field in ('n','excluded','exact','new_exclusion','changed','uncertain'):
                    self.assertEqual(sum(counts['q'+str(q)][field] for q in range(6)),
                                     counts['all'][field])
                for tag,row in counts.items():
                    self.assertEqual(row['prior_excluded'],result['prior'][tag]['excluded'])
                    self.assertEqual(row['new_exclusion']-row['removed_exclusion'],
                                     row['excluded']-row['prior_excluded'])
                    self.assertLessEqual(row['exact']+row['uncertain'],row['n'])
                    self.assertLessEqual(row['flip_changes'],row['n'])

    def test_frozen_exploration_and_no_profile_transfer(self):
        data = json.loads((d.HERE/'summary.json').read_bytes())['results']
        for mode in d.MODES:
            row = data[mode+'/full']
            self.assertEqual(row['ceilings']['base']['strict']['ceiling_single_A_only'],22)
            self.assertEqual(row['ceilings']['base']['ordered']['ceiling_single_A_only'],17)
            for name,n in (('base',3),('depth',6)):
                v = row['evaluation']['family/'+name+'/1']
                self.assertEqual(v['counts']['strict']['exact'],n)
            for scope in ('family','profile'):
                v = data[mode+'/observed']['evaluation'][scope+'/depth/2']
                self.assertEqual(v['counts']['all']['changed'],0)
                self.assertEqual(v['counts']['strict']['exact'],0)
                self.assertEqual(v['counts']['ordered']['exact'],0)


if __name__=='__main__':
    unittest.main()
