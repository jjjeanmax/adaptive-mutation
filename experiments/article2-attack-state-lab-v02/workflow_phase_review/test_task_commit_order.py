import copy
import unittest
from itertools import product

from .task_commit_order import AGE, ALL, commit_order, exercise_set, recipient_sets


class CommitOrderTests(unittest.TestCase):
    def setUp(self):
        self.keys = [['run', 'session', 'service', str(i), 'page', 'user', 'r2'] for i in range(2)]
        self.units = ['left', 'right']
        self.scope = dict(generation='boot', base=8, opened=10, tick=100)
        self.order = dict(generation='boot', revision=2, complete=True, received=96,
                          workers=[dict(attempt=k[:], before=8+i, after=9+i, generation='boot')
                                   for i,k in enumerate(self.keys)],
                          journal=[dict(ordinal=9+i, unit=u, generation='boot')
                                   for i,u in enumerate(self.units)])
        self.receipts = dict(received=95, rows=[dict(attempt=k[:], revision=2, unit=u)
                             for k,u in zip(self.keys,self.units)])
        self.demand = dict(attempts=copy.deepcopy(self.keys), units=self.units[:], revision=2,
                           complete=True, received=94, windows=[[20,40],[25,80]],
                           samples=[[10,[1,1]],[50,[0,1]],[90,[0,0]]],
                           arrivals=[[0,0],[0,0]], cancellations=[[0,0],[0,0]])

    def read(self, lane=0):
        return commit_order(self.keys,self.units,lane,self.order,**self.scope)

    def combine(self, lane=0):
        return recipient_sets(self.keys,self.units,lane,self.receipts,self.demand,
                              self.order,**self.scope)

    def test_inverse_reordering(self):
        for first, output, lane in product(range(2),repeat=3):
            for i,worker in enumerate(self.order['workers']):
                worker.update(before=8+(first^i), after=9+(first^i))
            for i,row in enumerate(self.order['journal']):
                row['unit'] = self.units[i^output]
            self.assertEqual(self.read(lane).unit,self.units[lane^first^output])

    def test_reject_foreign_dropped_repeated_and_supplemented(self):
        saved = self.order
        for target in ('workers','journal'):
            for transform in (lambda rows: rows[:1], lambda rows: rows+rows[:1],
                              lambda rows: [rows[1],rows[1]], lambda rows: rows[::-1]):
                self.order = copy.deepcopy(saved)
                self.order[target] = transform(self.order[target])
                self.assertIsNone(self.read().unit)
            for field,value in (('generation','previous'),('phase','q0')):
                self.order = copy.deepcopy(saved)
                self.order[target][0][field] = value
                self.assertIsNone(self.read().unit)

    def test_invalid_cut_and_keys(self):
        for field,value in (('generation','old'),('received',10),('received',100),
                            ('revision',2.0),('complete',1),('extra',None)):
            saved = self.order
            self.order = dict(saved,**{field:value})
            self.assertIsNone(self.read().unit)
            self.order = saved
        self.assertIsNone(self.read(True).unit)
        for t in (0,96,10+AGE,True,100.0):
            self.scope['tick'] = t
            self.assertIsNone(self.read().unit)
        self.scope['tick'] = 100
        self.keys[0][3] = 'other'
        self.assertTrue(all(f.unit is None for f in self.combine().values()))

    def test_discontinuous_ordinals(self):
        saved = self.order
        for target,field,value in (('workers','before',True),('workers','after',10),
                                   ('journal','ordinal',9.0),('journal','ordinal',11),
                                   ('journal','unit','right'),('journal','unit','foreign')):
            self.order = copy.deepcopy(saved)
            self.order[target][0][field] = value
            self.assertIsNone(self.read().unit)
        self.order = saved
        self.scope['base'] = 9
        self.assertIsNone(self.read().unit)

    def test_shared_dispatcher_swaps_both(self):
        for i,row in enumerate(self.receipts['rows']):
            row['unit'] = self.units[1-i]
        self.demand['samples'][1][1].reverse()
        out = self.combine()
        self.assertEqual(out['single'].unit,'right')
        self.assertEqual(out['order'].unit,'left')
        self.assertIsNone(out['shared'].unit)

    def test_both_open_no_order_evidence(self):
        self.demand['windows'][0][1] = 70
        self.assertIsNone(self.combine()['demand'].unit)
        self.assertEqual(self.combine()['shared'].unit,'left')
        self.order = None
        self.assertIsNone(self.combine()['shared'].unit)
        self.assertIsNone(self.combine()['single'].unit)
        self.demand['windows'][0][1] = 40
        self.assertEqual(self.combine()['single'].unit,'left')
        self.assertIsNone(self.combine()['shared'].unit)

    def test_wrong_window_and_invalid_receipts(self):
        self.demand['samples'][0][0] = 11
        self.receipts['rows'][1]['unit'] = 'left'
        out = self.combine()
        self.assertIsNone(out['demand'].unit)
        self.assertIsNone(out['receipt'].unit)
        self.assertIsNone(out['shared'].unit)

    def test_exercise_only_and_expiry(self):
        answer = self.combine()['shared']
        args = (answer,self.units,'left',{'q3'})
        self.assertEqual(exercise_set(*args,at=102),set(ALL))
        self.assertEqual(exercise_set(*args,at=102,exercise=True),{'q0'})
        self.assertEqual(exercise_set(*args,at=10+AGE,exercise=True),{'q0','q3'})
        self.assertEqual(exercise_set(answer,self.units,'right',{'q5'},at=102,exercise=True),{'q5'})
        self.assertEqual(exercise_set(answer,self.units,'right',{'q0'},at=102,exercise=True),set(ALL))
