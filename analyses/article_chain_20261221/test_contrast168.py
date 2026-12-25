"""Small non-private examples for the offline audit."""
from itertools import product
import unittest

import contrast168 as c
from phase_request_history import Query, LIMIT
from phase_request_series import Intake, Link


def e(t, obj, host=0, moved=False, method='GET'):
    return c.Event(t, method, host, obj, moved)


def row(index, before, after, obj):
    name = str(index)
    return index, Intake(Query(name, before, obj, 'GET'), 0), Link(name, after)


class Contrast(unittest.TestCase):
    def test_exact_oracle_count(self):
        cells = {'a':[(1,0),(2,0),(3,1)], 'b':[(1,4),(1,5)], 'c':[(3,1)]}
        stats = c.count(cells)
        best = max(sum(int(q == guess) for guess, cell in zip(guesses, cells.values())
                       for _, q in cell) for guesses in product(range(6), repeat=3))
        self.assertEqual(stats['ceiling'], best)
        self.assertEqual((stats['mixed'], stats['unique'], stats['shared_runs']), (2,1,1))

    def test_tied_renaming_and_later_recurrence(self):
        def keys(a,b,new,host):
            h = c.History().append(1,[(e(1,a,host),e(1,b,host))])
            return h.views(e(2,new,host))
        left, right = keys(1,2,1,0), keys(8,7,7,9)
        self.assertEqual(left['grouped'], right['grouped'])
        self.assertNotEqual(left['serial'], right['serial'])
        self.assertNotEqual(left['grouped'], keys(8,7,6,9)['grouped'])

    def test_group_only_difference_and_time(self):
        tie = c.History().append(1,[(e(1,0), e(1,0))])
        seq = c.History().append(1,[(e(1,0),)]).append(2,[(e(2,0),)])
        x, y = tie.views(e(3,0)), seq.views(e(3,0))
        self.assertEqual(x['serial'], y['serial'])
        self.assertNotEqual(x['grouped'], y['grouped'])
        late = seq.views(e(3+LIMIT,0))
        self.assertEqual(y['grouped'], late['grouped'])
        self.assertEqual(late['age'][1], 0)
        self.assertEqual(y['age'][1], 2)

    def test_key_change_applied_only_after_all_predictions(self):
        def trial(after):
            rows = [(1,[row(0,'a','a',0)]),
                    (2,[row(1,'a',after,0),row(2,'b','b',1)]),
                    (3,[row(3,'b','b',2)])]
            return dict(c.observe(rows))
        before, moved = trial('a'), trial('b')
        for j in (0,1,2):
            self.assertEqual(before[j], moved[j])
        self.assertEqual(len(moved[2]['serial']), 1)
        self.assertEqual(len(moved[3]['serial']), 4)
        self.assertNotEqual(before[3]['grouped'], moved[3]['grouped'])

    def test_adjacent_method_runs(self):
        h = c.History()
        for i,m in enumerate(['GET','GET','POST','GET','GET','POST'], 1):
            h = h.append(i,[(e(i,0,method=m),)])
        keys = h.views(e(7,1,method='POST'))
        self.assertEqual([len(keys[f'last{k}']) for k in (1,2,3)], [2,4,5])

    def test_ambiguous_source_rejected(self):
        with self.assertRaises(ValueError):
            dict(c.observe([(1,[row(0,'a','b',1), row(1,'a','c',2)])]))
        with self.assertRaises(ValueError):
            dict(c.observe([(1,[row(0,'a','b',1), row(1,'b','a',2)])]))


if __name__ == '__main__':
    unittest.main()
