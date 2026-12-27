from collections import Counter, defaultdict
from itertools import product
import json
from random import Random
import unittest

import bounds223 as b
import dispatch_score223 as d
import inline_score223 as s
import score223 as p
import workers_score223 as w
from phase_request_task_table import RequestTable


class Audit(unittest.TestCase):
    def test_digest_and_counter_checks(self):
        item = [1,1,[1,1],[0,2,4,5,7,9],315,46566]
        old = [(1,1)]
        def load():
            return d.unpack(d.s.compress([item]),old,'direct')
        self.assertEqual(load(),[item])
        for column,bad in ((2,[2,1]),(3,[0,3,2,5,7,9]),(4,316),(5,46565)):
            was = item[column]
            item[column] = bad
            with self.assertRaises(ValueError):
                load()
            item[column] = was
        frame = d.s.compress([item])
        frame[1] = '0'*64
        with self.assertRaises(ValueError):
            d.unpack(frame,old,'direct')

    def test_gates_are_strict_and_separate(self):
        times = [1,2,3,5,7,9]
        self.assertEqual(d.gates(times,9,6),(True,True,False))
        self.assertEqual(d.gates(times,10,5),(True,False,True))
        self.assertEqual(d.gates(times,10,6),(True,True,True))
        for end in (7,d.GAP):
            self.assertEqual(d.gates(times[:-1]+[end],d.GAP+1,6),(False,)*3)

    def test_no_invented_times_on_controls(self):
        cells = defaultdict(Counter)
        p.pair_grade(cells,'origin',(0,4),[[1,1],[16,16]])
        self.assertEqual(cells['origin/common/all']['correct'],2)
        self.assertTrue(all('timely' not in row for row in cells.values()))

    def test_local_pairs_and_reordered_mask(self):
        data = p.recorded()
        data['rows'][0]['estimates'][0][0] = 0
        with self.assertRaises(ValueError):
            p.verify_clocks(data)

    def test_worker_archives(self):
        w.verified()
        s.sealed()
        self.assertEqual(len(d.sealed()),144)

    def test_optimum_agrees_with_exhaustion(self):
        rows = [(0,2,3),(3,2,0),(0,1,1),(3,0,0),(2,0,3),(2,0,3)]
        options = [tuple(sum(col) for col in zip(*[r for r,z in zip(rows,sel) if z]))
                   for sel in product((False,True),repeat=len(rows)) if any(sel)]
        for q in range(3):
            for cap in product((0,1,2,4,7),repeat=3):
                best = max([0]+[v[q] for v in options if all(
                    k==q or v[k]<=cap[k] for k in range(3))])
                self.assertEqual(b.optimum(rows,cap,q)['correct'],best)

    def test_per_phase_ceilings(self):
        groups = json.loads((d.HERE/'bounds223.json').read_bytes())['groups']
        cells = groups['clean/clock/0']
        self.assertEqual([x['correct'] for x in cells['maxima']],[4196,749,321,251,105,71])
        self.assertEqual([q for q,x in enumerate(cells['maxima'])
                          if x['correct']<cells['required'][q]],[2,3,4])

    def test_exact_lookup_against_all_branches(self):
        rng = Random(223)
        table = RequestTable(json.loads(p.f.MODEL.read_bytes()))
        for _ in range(500):
            hist = tuple((rng.randrange(2),rng.randrange(3),rng.randrange(28))
                         for _ in range(rng.randrange(49)))
            self.assertEqual(table.expand(hist),tuple(table.direct.prepare(hist,3).values()))


if __name__=='__main__':
    unittest.main()
