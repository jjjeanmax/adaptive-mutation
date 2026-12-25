import json
import unittest

from intervals149 import LIMIT, score


def example(request='r', task='a', phase=3, at=10, *, version=1, session='s'):
    scope = dict(session=session, task=task, version=version)
    common = dict(scope, request=request, at=at)
    return (dict(common, mask=1 << phase, bound=True, arrival=at+1),
            dict(common, finish=100), dict(scope, start=0, end=100, phase=phase))


class IntervalsTests(unittest.TestCase):
    def setUp(self):
        self.p, self.r, self.i = example()

    def test_parallel_tasks_same_time_and_counterfactual(self):
        other, reg, label = example('other', 'b', 0)
        p, r = [other,self.p], [self.r,reg]
        result = score(p,r,[label,self.i])
        self.assertEqual(result['total'],2)
        self.assertTrue(result['phases']['q0']['both'])
        self.assertTrue(result['phases']['q3']['both'])
        self.assertFalse(result['all_met'])
        self.assertEqual(result,score(p[::-1],r[::-1],[self.i,label]))
        changed = score(p,r,[label,dict(self.i,phase=5)])
        self.assertEqual(changed['phases']['q0'],result['phases']['q0'])
        self.assertEqual(changed['phases']['q5']['excluded'],1)
        self.assertEqual(changed['phases']['q3']['n'],0)
        self.assertEqual(p,[other,example()[0]])
        swapped = score([dict(self.p,task='b'),dict(other,task='a')],r,[self.i,label])
        self.assertEqual(swapped['binding_mismatch'],2)
        self.assertEqual(swapped['unverified'],2)
        for key in ('q0','q3'):
            cell = swapped['phases'][key]
            self.assertEqual((cell['n'],cell['right'],cell['timely']),(1,0,0))
            self.assertFalse(cell['both'])

    def test_all_binding_fields_and_missing_rows(self):
        for patch in (dict(session='elsewhere'),dict(task='b'),dict(version=2),dict(at=9),
                      dict(bound=False),None):
            with self.subTest(patch=patch):
                ps = [dict(self.p,**patch)] if patch else []
                out = score(ps,[self.r],[self.i])
                self.assertEqual((out['total'],out['unverified'],out['unknown']),(1,1,0))
                self.assertEqual(out['missing_prediction'],int(patch is None))
                cell = out['phases']['q3']
                self.assertEqual((cell['n'],cell['right'],cell['timely'],cell['excluded']),(1,0,0,0))
        unknown = score([],[self.r],[])
        self.assertEqual((unknown['total'],unknown['unverified'],unknown['unknown']),(1,1,1))

    def test_separate_sessions_even_with_same_task_name(self):
        p,r,i = example('b',session='second',phase=5)
        o = score([p,self.p],[r,self.r],[i,self.i])
        self.assertEqual(o['phases']['q3']['right'],1)
        self.assertEqual(o['phases']['q5']['right'],1)

    def test_first_tick_gap_null_version_and_close(self):
        for spans in ([],[dict(self.i,start=10)],[dict(self.i,end=10)],
                      [dict(self.i,phase=None)],[dict(self.i,version=2)],
                      [dict(self.i,end=9),dict(self.i,start=11)]):
            out = score([self.p],[self.r],spans)
            self.assertEqual(out['unknown'],1)
            self.assertFalse(out['all_met'])
            self.assertEqual(sum(c['n'] for c in out['phases'].values()),0)

    def test_boundary_and_unchanged_split(self):
        old = dict(self.i,end=10)
        new = dict(self.i,start=10,phase=5)
        for stamp,q in ((9,3),(10,None),(11,5)):
            p,r,_ = example(at=stamp)
            out = score([p],[r],[old,new])
            self.assertEqual(out['unknown'],int(q is None))
            if q is not None:
                self.assertEqual(out['phases'][f'q{q}']['n'],1)
        split = score([self.p],[self.r],[old,dict(new,phase=3)])
        self.assertEqual(split,score([self.p],[self.r],[self.i]))
        changed = score([self.p],[self.r],[old,dict(new,version=2,phase=3)])
        self.assertEqual(changed['unknown'],1)

    def test_ambiguity_with_independent_clock_errors(self):
        spans = [dict(self.i,end=20),dict(self.i,start=20,phase=5)]
        for stamp in range(1,30):
            p,r,_ = example(at=stamp)
            out = score([p],[r],spans,uncertainty_ns=2)
            self.assertEqual(out['unknown'],int(stamp<=4 or abs(stamp-20)<=4))

    def test_delivery_on_and_after_transition(self):
        spans = [dict(self.i,end=30),dict(self.i,start=30,phase=5)]
        for at,u,expected in ((29,0,(1,0,0,0)),(30,0,(0,1,0,0)),(31,0,(0,1,1,0)),
                              (27,1,(1,0,0,0)),(28,1,(0,0,0,1)),(31,1,(0,0,0,1)),
                              (32,1,(0,1,0,0)),(33,1,(0,1,1,0))):
            o = score([dict(self.p,arrival=at)],[self.r],spans,uncertainty_ns=u)
            self.assertEqual(o['phases']['q3']['right'],1)
            self.assertEqual((o['phases']['q3']['timely'],o['crossed'],o['changed_phase'],
                              o['boundary_uncertain']),expected)
        late = score([dict(self.p,arrival=33)],[self.r],[spans[0],dict(spans[1],version=2)])
        self.assertEqual((late['crossed'],late['changed_phase']),(1,0))

    def test_missing_finish_or_arrival_and_strict_deadlines(self):
        for finish,arrival,u,expected in ((100,None,0,0),(None,12,0,0),(20,20,0,0),
                                        (20,19,0,1),(20,18,1,0),(20,17,1,1),
                                        (2*LIMIT,10+LIMIT,0,0),(2*LIMIT,9+LIMIT,0,1),
                                        (2*LIMIT,8+LIMIT,1,0),(2*LIMIT,7+LIMIT,1,1)):
            o = score([dict(self.p,arrival=arrival)],[dict(self.r,finish=finish)],
                      [dict(self.i,end=2*LIMIT)],uncertainty_ns=u)
            self.assertEqual(o['missing_finish'],int(finish is None))
            self.assertEqual(o['missing_arrival'],int(arrival is None))
            self.assertEqual(o['phases']['q3']['right'],1)
            self.assertEqual(o['phases']['q3']['timely'],expected)

    def test_all_masks(self):
        for mask in range(1,64):
            q = score([dict(self.p,mask=mask)],[self.r],[self.i])['phases']['q3']
            self.assertEqual((q['right'],q['timely'],q['excluded']),
                             (int(mask==8),int(mask==8),int(not mask & 8)))

    def test_joint_thresholds_and_unverified_veto(self):
        ps,rs,spans = [],[],[]
        for q in range(6):
            for j in range(20):
                p,r,i = example(f'{q}-{j}',f'task{q}',q)
                if j==0:
                    p['mask'] = 1 << ((q+1)%6)
                elif j<4:
                    p['mask'] = 63
                ps.append(p)
                rs.append(r)
            spans.append(i)
        result = score(ps,rs,spans)
        self.assertTrue(result['all_met'])
        self.assertEqual(result,json.loads(json.dumps(result)))
        for cell in result['phases'].values():
            self.assertEqual((cell['n'],cell['timely'],cell['excluded']),(20,16,1))
        for index,change in ((1,dict(mask=2)),(4,dict(mask=63)),(0,dict(bound=False))):
            changed = list(ps)
            changed[index] = dict(ps[index],**change)
            self.assertFalse(score(changed,rs,spans)['phases']['q0']['both'])
        self.assertFalse(score(ps[1:],rs,spans)['all_met'])
        self.assertFalse(score([],[],[])['all_met'])

    def test_reject_duplicates_foreign_keys_overlaps(self):
        for p,r,i in (([self.p]*2,[self.r],[self.i]),([self.p],[self.r]*2,[self.i]),
                      ([dict(self.p,request='absent')],[self.r],[self.i]),
                      ([],[],[self.i,self.i]),([],[],[self.i,dict(self.i,phase=None)]),
                      ([],[],[self.i,dict(self.i,version=2,start=99,end=110)])):
            with self.assertRaises(ValueError):
                score(p,r,i)

    def test_strict_schema(self):
        for field in ('at','version','bound','mask','arrival','task','request','session'):
            for value in (False if field!='bound' else 1, -1, '', 1.1):
                with self.assertRaises(ValueError):
                    score([dict(self.p,**{field:value})],[self.r],[self.i])
        for patch in (dict(mask=64),dict(mask=0),dict(version=0),dict(arrival=9),dict(phase=3)):
            with self.assertRaises(ValueError):
                score([dict(self.p,**patch)],[self.r],[self.i])
        for patch in (dict(phase=True),dict(phase=6),dict(start=-1),dict(end=0),dict(end=False)):
            with self.assertRaises(ValueError):
                score([],[],[dict(self.i,**patch)])
        for bad in (True,10,9,10.5):
            with self.assertRaises(ValueError):
                score([],[dict(self.r,finish=bad)],[])
        for bad in (True,-1,1.0):
            with self.assertRaises(ValueError):
                score([],[],[],uncertainty_ns=bad)


if __name__ == '__main__':
    unittest.main()
