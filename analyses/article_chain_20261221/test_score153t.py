"""Protocol tests without private traces, local clock or SQL engine."""
import unittest

import bounds153 as b
import spacing153 as sp
from prepare135 import read


def frame(raw=100, entry=5, notification=15, accepted=50, done=75):
    return [0, raw, entry, 10, notification, accepted-2, accepted, done, done+1]


def tape(cost=0, **kwargs):
    measured = frame(**kwargs)
    return (0,(cost,cost),measured,measured)


class Timing(unittest.TestCase):
    def test_deadlines_are_strict(self):
        rows = list(sp.scoring.methods((25,45), frame(), frame(done=150)))
        self.assertEqual([r[-1] for r in rows],
                         [(True,True),(True,True),(False,False),(True,False)])
        rows = list(sp.scoring.methods((0,0), frame(accepted=250000000,done=300000000), frame()))
        self.assertEqual(rows[0][-1],(False,False))

    def test_coincident_readings_are_not_serialized_by_input_order(self):
        seq = [tape(notification=30),tape(notification=10)]
        flags, stats = sp.queue([20,20],seq,0,1)
        self.assertEqual(flags,[(True,True),(True,True)])
        self.assertEqual(stats['worst_wait_ns'],20)
        self.assertEqual(stats['waiting'],1)
        self.assertEqual(sp.queue([20,20],seq[::-1],0,1)[0],flags[::-1])

    def test_work_backlog_is_debited_once_per_group(self):
        seq = [tape(),tape(40),tape(40)]
        flags, stats = sp.queue([10,100,100],seq,1,1)
        self.assertEqual(flags,[(True,True),(True,True),(False,False)])
        self.assertEqual(stats['worst_wait_ns'],45)
        self.assertEqual(stats['worker_not_free'],1)
        self.assertEqual(stats['intervals'],1)
        self.assertEqual(sp.queue([10,100,100],seq,1,10)[0][1],(False,False))

    def test_frozen_numbers_are_nested(self):
        timing, queue = read('score153t'), read('spacing153')
        for k,g in timing['groups'].items():
            if k.endswith('/all'):
                self.assertLessEqual(g['strict'],g['before_end'])
                self.assertLessEqual(g['before_end'],g['right'])
                self.assertEqual(g['n'],g['right']+g['ambiguous']+g['incorrect_single'])
                if '_full/' not in k:
                    head=k[:-3]
                    self.assertLessEqual(queue['groups'][head+'1/all']['strict'],g['strict'])
                    self.assertLessEqual(timing['groups'][k[:-4]+'_full/all']['strict'],g['strict'])


class Bounds(unittest.TestCase):
    def record(self, code):
        return dict(events=[dict(source='http',target='a',received_s=t,status=x)
                            for t,x in ((1,200),(2,code))],
                    clients=[dict(time_s=t,actor=actor,status=x) for t,actor,x in
                             ((3,'legit',200),(4,'agent',code))])

    def test_joint_assignment(self):
        ids, paths = next(b.blocks(self.record(200)))
        self.assertEqual(ids,[0,1])
        self.assertEqual(set(paths),{(1,0),(0,1)})
        self.assertEqual(next(b.blocks(self.record(500)))[1],[(0,1)])

    def test_rate_extrema_include_changing_denominator(self):
        seen = b.extend({(20,16,1)}, {(1,1,0),(1,0,1),(0,0,0)})
        c = b.bounds(seen)
        self.assertEqual(c['right'],[[16,21],[17,21]])
        self.assertEqual(c['excluded'],[[1,21],[2,21]])
        self.assertFalse(c['always_pass'])
        self.assertTrue(b.bounds({(20,16,1)})['always_pass'])

    def test_full_dataset_totals(self):
        x = read('bounds153')
        self.assertEqual(sum(int(k)*v for k,v in x['blocks'].items()),x['unresolved'])
        for mode in b.a.MODES:
            cells = [x['per_phase'][mode+f'/q{q}'] for q in range(6)]
            self.assertEqual([sum(c['n'][s] for c in cells) for s in (0,1)], [27857,27857])


if __name__ == '__main__':
    unittest.main()
