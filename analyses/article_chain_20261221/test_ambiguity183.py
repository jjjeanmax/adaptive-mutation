"""Cross-check the archive bound by enumerating every exchangeable decision."""
from itertools import product
import json
from pathlib import Path
import unittest

from ambiguity183 import upper_bound


def brute(rows):
    cells = sorted({tuple(sorted(x)) for x,_ in rows})
    choices = [((), (0,1)) if a == b else ((), (0,), (1,), (0,1)) for a,b in cells]
    best = 0
    for decisions in product(*choices):
        correct = 0
        for signals, target in rows:
            key = tuple(sorted(signals))
            picked = decisions[cells.index(key)]
            order = sorted((0,1), key=signals.__getitem__)
            result = {order[i] for i in picked}
            correct += result == (set() if target is None else {target})
        best = max(correct, best)
    return best


class TestBounds(unittest.TestCase):
    def test_all_orderings(self):
        values = list(product((0,1), repeat=2))
        options = list(product(values, (None,0,1)))
        for rows in product(options, repeat=3):
            self.assertEqual(upper_bound(rows)['max_exact'], brute(rows))

    def test_same_task_output_cannot_break_tie(self):
        result = upper_bound([((0,0),1), ((0,0),0), ((0,0),None)])
        self.assertEqual(result['max_exact'], 1)
        self.assertEqual(result['target_ties'], 2)
        self.assertEqual(result['other_conflicts'], 0)

    def test_relabel_only_one_task_pair(self):
        rows = [((0,1),1), ((1,0),0), ((1,0),None)]
        self.assertEqual(upper_bound(rows), upper_bound([((1,0),0)]+rows[1:]))
        self.assertEqual(upper_bound(rows)['max_exact'], 2)

    def test_reject_bad_inputs(self):
        for rows in ([], [((1,),0)], [((0,1),False)], [((1,1),2)]):
            with self.assertRaises(ValueError):
                upper_bound(rows)

    def test_verified_totals(self):
        data = json.loads(Path(__file__).with_name('ambiguity183.json').read_bytes())
        cells = data['by_state']
        x,y,z = [cells['high/'+p] for p in
                 ('both_running/q0_q0','both_running/q0_unknown','target_finished/q0_unknown')]
        self.assertEqual((x,y,z), (13,23,36))
        rows = [((0,0),1)]*x + [((0,1),1)]*y + [((0,1),None)]*z
        self.assertEqual(brute(rows), 36)
        self.assertEqual(data['high']['sets'], upper_bound(rows))
        self.assertEqual(data['high']['sets_progress']['max_exact'], y+z)
        self.assertIsNone(data['measured_actuation'])
        self.assertIsNone(data['corporate_validation'])
        for row in data['high'].values():
            self.assertEqual(row['blocks'], 72)
            self.assertEqual(row['max_exact'] + row['min_wrong'], 72)
            self.assertEqual(row['target_ties'] + row['other_conflicts'],row['min_wrong'])
