"""Software checks for a pool with two occupied slots."""
from copy import deepcopy
import unittest

from . import task_pool as p


KEY = ['session','boot','job','transaction',1,'slot',1]


def fixture():
    def records(kind, stamp):
        return [dict(key=KEY.copy(),channel=kind+str(i),seen=stamp,target='here') for i in range(2)]
    return dict(key=KEY.copy(),work=dict(source='inside',field='content',channel=None,
                page=['item','data'],arg='item',product=['match','item']),seen=5,
                order=records('order',2),use=records('use',6))


class Pool(unittest.TestCase):
    def test_symmetric_pairs_and_normal_mode(self):
        for clash in (False, True):
            obs = fixture()
            if clash:
                for r in obs['use']:
                    r['target'] = 'other'
            for exercise in (False,True):
                row = p.estimate(obs,1,7,10,exercise=exercise)
                self.assertEqual(row['phases'],(['q3'] if clash else ['q0']) if exercise else ['q0','q3'])
                self.assertEqual(row['order_only'],p.ALL)
                self.assertEqual(row['operation_only'],['q0','q3'])
                self.assertFalse(row['automatic_defender_action_authorized'])

    def test_copy_conflict_and_time(self):
        for kind in ('order','use'):
            for changes in (dict(seen=7),dict(seen=0),dict(channel=kind+'1'),
                            dict(target='other'),dict(key=KEY[:-1]+[2])):
                e = fixture()
                e[kind][0].update(changes)
                self.assertEqual(p.estimate(e,1,7,10,exercise=True)['phases'],['q0','q3'])
            e = fixture()
            e[kind][0] = None
            self.assertEqual(p.estimate(e,1,7,10,exercise=True)['phases'],['q0','q3'])
        e = fixture()
        e['truth'] = 1
        self.assertEqual(p.estimate(e,1,7,10,exercise=True)['phases'],p.ALL)

    def test_one_invocation_and_one_deadline(self):
        msg = p.seal(KEY,p.estimate(fixture(),1,7,10,exercise=True),1,8,10)
        pin = p.decision_digest(msg)
        self.assertEqual(p.current(msg,pin,KEY,9,10)['phases'],['q0'])
        for i,k in enumerate(KEY):
            other = KEY.copy()
            other[i] = k+1 if type(k) is int else k+'2'
            self.assertEqual(p.current(msg,pin,other,9,10)['phases'],p.ALL)
        for key in (None,KEY[:-1]+[True],KEY[:-1]+[1.0]):
            self.assertEqual(p.current(msg,pin,key,9,10)['phases'],p.ALL)
        for r,t in ((9,11),(7,10),(10,9)):
            self.assertEqual(p.current(msg,pin,KEY,r,t)['phases'],p.ALL)
        tampered = deepcopy(msg)
        tampered['answer']['phases'] = ['q5']
        self.assertEqual(p.current(tampered,pin,KEY,9,10)['phases'],p.ALL)
