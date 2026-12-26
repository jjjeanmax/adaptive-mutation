"""Tiny hand-scored holdout, timing boundary and population tests."""
from collections import Counter
from fractions import Fraction
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import capture208 as c
import score208 as s

A = ('event', 'model1', 'title', 'group', 'record', 'role')
B = ('event', 'model2', 'other', 'group', 'record', 'role')
C = ('other',) + B[1:]


class HoldoutTests(unittest.TestCase):
    def test_reference_org_with_new_incident_excluded_and_time_ties(self):
        x, y = '2026-01-01T10:00:00.000Z', '2026-01-01T10:00:01.000Z'
        lines = [((3,4),y,C,None), ((3,4),x,B,None), ((3,4),x,A,None),
                 ((3,4),x,B,None), ((3,4),y,C,None), ((3,9),x,A,None),
                 ((2,4),x,C,None), ((3,9),'',B,None)]
        orgs, seen, desc, grades, counts = c.batch(lines, {2})
        self.assertEqual((orgs, len(seen), grades), ({2,3},3,{}))
        self.assertEqual(desc, {(3,4):(c.stamp_of(x),(A,B))})
        self.assertEqual(counts['missing_time'],1)
        self.assertEqual(counts['overlap_rows'],1)

    def test_labels_do_not_change_target_input(self):
        with TemporaryDirectory() as d:
            f = Path(d)/'toy.csv'
            def output(y):
                f.write_text(','.join(c.COLUMNS)+',IncidentGrade\n'
                             +'1,1,2026-01-01T10:00:00.000Z,'+','.join(A)+','+y+'\n',
                             encoding='utf-8')
                return c.batch(c.signals(f,training=False),set())
            self.assertEqual(output(c.TP),output(c.BP))
            self.assertFalse(output('')[3])

    def test_weighting_reversal_and_mixed_groups(self):
        model = c.Reference([(1,(A,),True)]*19 + [(2,(A,),False)]
                            +[(2,(B,),False),(3,(B,),False)])
        rows = {(4,(A,)):Counter(TP=2,BP=1,FP=5),
                (5,(A,)):Counter(BP=1),(5,(B,)):Counter(BP=1,unknown=7)}
        out = s.vote_report(rows,{(v,):c.forecast(model,(v,)) for v in (A,B)},
                            model.overall.pooled)
        self.assertEqual(out['matched_pairs'],1)
        self.assertEqual(out['matched_organizations'],1)
        self.assertEqual(out['risks']['full/balanced']['n'],5)
        self.assertEqual(out['risks']['full/balanced']['forced_correct'],3)
        self.assertEqual(out['risks']['full/balanced']['brier'],0.2)
        self.assertEqual(out['risks']['full/balanced']['macro_brier'],0.1875)
        self.assertEqual(out['risks']['full/balanced']['ece'],0)
        self.assertEqual(out['strict']['full/pooled']['BP']['excluded'],2)
        self.assertEqual(out['strict']['full/robust']['BP']['correct'],1)
        self.assertEqual(out['strict']['union/pooled']['TP']['ambiguous'],2)
        self.assertFalse(out['comparison']['full']['improved'])

    def test_empty_and_unknown(self):
        self.assertIsNone(s.probabilities({},True))
        self.assertFalse(s.binary({'TP':Counter(),'BP':Counter()})['TP']['safe'])
        model = c.Reference([(1,(A,),False),(2,(A,),False)])
        cells = {(4,(C,)):Counter(TP=1,unknown=2)}
        out = s.vote_report(cells,{(C,):c.forecast(model,(C,))},Fraction(0))
        self.assertEqual(out['strict']['full/unseen/robust']['TP']['ambiguous'],1)
        self.assertEqual(out['strict']['full/unseen/pooled']['TP']['excluded'],1)

    def test_exact_limit_includes_equality(self):
        row = s.binary({'TP':Counter(TP=16,BP=1,uncertain=3),
                        'BP':Counter(BP=16,TP=2,uncertain=2)})
        self.assertTrue(row['TP']['enough'] and row['TP']['safe'])
        self.assertFalse(row['BP']['safe'])
