"""Arithmetic controls. No guest or observer code required."""
from copy import deepcopy
from fractions import Fraction
from itertools import product
import unittest

if __package__:
    from . import metrics as m
else:
    import metrics as m


def lane(task, mode, extra, actual, options):
    base = ['q0', 'q'+str(mode)]
    joint = ['q0'] if options==[0] else [base[1]] if options==[1] else base
    return dict(task=task, mode=mode, extra=extra, expected=0, actual=actual,
                directions=options, observed=options.copy(),
                phases=dict(base=base, separate=base, joint=joint, robust=base),
                delivered=dict(open=True,separate=False,joint=joint==['q0'],local=actual==0))


def event(lanes, version=1, elapsed=m.LIMIT):
    return dict(condition=1,session='s',version=version,lanes=lanes,elapsed_ns=elapsed,
                receipt_ns=elapsed+1,shared=0,shared_paths=[])


def grid():
    for c in range(1,7):
        for x,y in product(range(10),repeat=2):
            for v in (1,2):
                ops = [lane(t, z%5+1, z>=5, int(z>=5), [int(z>=5)]) for t,z in zip('ab',(x,y))]
                yield dict(event(ops,v), session=f'{c}/{x}/{y}', condition=c)


class Scores(unittest.TestCase):
    def test_exact_thresholds_and_missed_deadline(self):
        def row(options, timely=True):
            return dict(current=lane('b', 5, True, 1, options),timely=timely)
        rows = [row([1])]*16 + [row([1],False),row([0]),row([0,1]),row([])]
        self.assertEqual(m.cell(rows,'joint'),dict(
            n=20, widths={'1':18,'2':2}, predictions={'q5':17,'q0':1,'q0,q5':2},
            correct=17, wrong=1, excluded=1, ambiguous=2, timely_correct=16,
            required=16, cap=1, meets=True))
        self.assertFalse(m.cell(rows[:-1],'joint')['meets'])
        self.assertFalse(m.cell(rows[1:],'joint')['meets'])
        self.assertEqual(m.route(rows),dict(n=20,correct=17,wrong=1,excluded=1,
                                           ambiguous=2,timely_correct=16,no_matching=1))

    def test_neighbor_and_same_task_are_separate(self):
        a,b = lane('a',1,False,0,[0]),lane('b',3,True,1,[1])
        second = [lane('b',1,False,0,[0]),lane('a',1,False,0,[0])]
        pairs = [event([a,b]),event(second,2)]
        rows = list(m.observations({('s',p['version']):p for p in reversed(pairs)}))
        result = m.summary(pairs,rows)
        t = result['transitions']
        self.assertEqual(t['changed']['n'],1)
        self.assertEqual(t['changed']['neighbor_correct'],1)
        self.assertEqual(t['unchanged']['neighbor_correct'],0)
        self.assertEqual(t['by_edge']['q3_q0']['joint']['timely_both_correct'],1)
        self.assertEqual(t['all']['joint']['singleton_switch'],1)
        self.assertEqual(result['estimate']['in_time'],2)
        self.assertEqual(result['receipt']['in_time'],0)

    def test_approval_is_not_purpose(self):
        rows = [dict(current=lane('a',3,False,1,[1])),dict(current=lane('b',4,True,0,[0]))]
        self.assertEqual(m.policy(rows,'local'),dict(n=2,ordinary=1,extra=1,
            permitted=1,outside=1,delivered=1,outside_delivered=0,permitted_held=0,
            extra_delivered=1,ordinary_held=1))

    def test_direction_train_does_not_use_test_roles(self):
        rows = [dict(condition=c,current=lane('b',1,e,t,[t])) for c,e,t in
                [(1,False,0),(2,True,1),(3,True,1),(4,True,0),(4,False,1),(5,True,0)]]
        report = m.transfer(rows)
        self.assertEqual(report['bins']['match']['probability'],'1/3')
        self.assertEqual(report['bins']['mismatch']['probability'],'3/4')
        self.assertEqual(Fraction(report['joint']),(Fraction(4,9)+Fraction(9,16))/2)
        self.assertEqual(Fraction(report['constant']),Fraction(13,50))

    def test_reduced_signatures_and_prefix(self):
        first = event([lane('a',1,False,0,[0,1]),lane('b',2,True,1,[1])])
        later = deepcopy(first)
        later['lanes'][0].update(extra=True,observed=[1,0])
        a,b = m.signature(first,0),m.signature(later,0)
        self.assertEqual(a,b)
        other = m.signature(dict(first,shared=1,shared_paths=[1]),0)
        self.assertNotEqual(a,other)
        rows = [dict(current=first['lanes'][0],history=(a,a)),
                dict(current=later['lanes'][0],history=(other,b))]
        self.assertEqual(m.bound(rows,False)['forced_errors'],1)
        self.assertEqual(m.bound(rows,True)['forced_errors'],0)

    def test_grid_and_duplicate_rejection(self):
        pairs = list(grid())
        report = m.report(pairs)
        self.assertEqual(report['all']['route']['n'],2400)
        self.assertEqual(report['all']['transitions']['all']['n'],1200)
        for group in report['conditions'].values():
            self.assertEqual(group['methods']['joint']['by_phase']['q0']['timely_correct'],200)
            self.assertEqual(group['methods']['joint']['by_phase']['q3']['timely_correct'],40)
        with self.assertRaises(ValueError):
            m.index(pairs[1:])
        with self.assertRaises(ValueError):
            m.index(pairs+[pairs[0]])
        pairs[0]['lanes'][1]['mode']=2
        with self.assertRaises(ValueError):
            m.index(pairs)


if __name__ == '__main__':
    unittest.main()
