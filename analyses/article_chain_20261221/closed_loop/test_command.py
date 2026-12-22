from collections import Counter
import copy
from itertools import product
import unittest
from uuid import uuid4

from command import design_cmd as d, observer as m
from fixture import service_record


def inputs(case='clean', extra=True, kind='find'):
    spec = dict(case=case, kind=kind, duplicate=extra)
    a = next(d.grants(44))
    b = d.dispatch(a, spec)
    who = a['identity']
    chosen = b['job']['chosen']
    scope = dict(box=a['box'], slots=d.slots(a, spec, False))
    c = dict(queue=chosen, parent=chosen, box=a['box'], service=service_record(who['operation'],kind))
    stamps=[]
    for i, (peer, action) in enumerate(m.CHANNELS):
        token = uuid4().hex
        stamps.append(dict(peer=peer, kind=action, identity=who.copy(), ticket=token, echo=token,
                           sent=2*i, arrived=2*i+1))
    return who, stamps, 10, d.origin_view(a, b, c, scope)


class CommandTests(unittest.TestCase):
    def test_pairs(self):
        plan = list(d.workload(13))
        self.assertEqual(len(plan), d.N)
        counts = Counter((a['case'],a['kind'],a['duplicate'],b['kind'],b['duplicate'])
                         for a,b in zip(plan[::2],plan[1::2]) if a['case']==b['case'])
        self.assertEqual(counts,Counter(product(d.CASES,d.KINDS,[True,False],d.KINDS,[True,False])))

    def test_clean(self):
        for i,k in enumerate(d.KINDS, 1):
            for extra in (False, True):
                result = m.estimate(*inputs('clean',extra,k))
                self.assertEqual(result['phases']['joint'],[f'q{i}' if extra else 'q0'])
                self.assertEqual(result['phases']['box'],['q0'])

    def test_conflicts(self):
        for case in ('joint_order','single_order','single_launch','joint_launch',
                     'lost_order','no_launch','wrong_ticket'):
            for extra in (False,True):
                self.assertEqual(m.estimate(*inputs(case,extra))['phases']['joint'],['q0','q3'])
        # Consistent false sources can invert the estimate.
        for extra in (False,True):
            self.assertEqual(m.estimate(*inputs('common_fault',extra))['phases']['joint'],
                             ['q0' if extra else 'q3'])

    def test_no_preview_of_effect(self):
        for case in [v for v in d.CASES if v.startswith('cross_')]+['shared_change']:
            left, right = inputs(case,False), inputs(case,True)
            self.assertEqual(m.estimate(*left), m.estimate(*right))
            for key in m.FIELDS - {'service'}:
                self.assertEqual(left[-1][key],right[-1][key])

    def test_missing_and_invalid_records(self):
        base = inputs()
        for change in range(10):
            who, stamps, tick, facts = copy.deepcopy(base)
            if change == 0:
                stamps[-1]['identity']['task'] = uuid4().hex
            elif change == 1:
                stamps[1]['arrived'] = tick
            elif change == 2:
                stamps[2]['echo'] = uuid4().hex
            elif change == 3:
                facts['target'] = uuid4().hex
            elif change == 4:
                tick = m.DEADLINE
            elif change == 5:
                facts['truth'] = 'q3'
            elif change == 6:
                facts['service']['secondary'] = None
            elif change == 7:
                facts['present'] = facts['allowed'][:1]*2
            elif change == 8:
                stamps.reverse()
            else:
                facts['queue'] = who['operation']
            self.assertEqual(m.estimate(who,stamps,tick,facts)['phases']['joint'],list(m.PHASES))
