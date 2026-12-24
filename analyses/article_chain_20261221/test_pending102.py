"""Synthetic pending-request timelines and aggregate checks without raw archives."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import pending102 as p


def one(rows,change=20):
    pair,category,counts = next(p.analyze([0,change],[3,4],rows))
    p.validate(counts)
    return category,counts


class Consumer(unittest.TestCase):
    def test_returned_latest(self):
        state,c = one([(5,6,3,0),(15,19,3,0),(21,23,4,0)])
        self.assertEqual(state,'strict')
        self.assertEqual((c['strict_pair'],c['held_pair'],c['pending_pair']),(1,1,0))

    def test_last_request_outstanding(self):
        for done in (20,22,25):
            state,c = one([(5,6,3,0),(15,done,6,1),(21,23,4,0)])
            self.assertEqual(state,'pending')
            self.assertEqual((c['strict_pair'],c['held_pair'],c['pending_pair']),(0,1,1))
            self.assertEqual(c['at_boundary'],int(done==20))
            self.assertEqual(c['pending_offset_1'],1)

    def test_pending_without_correct_new_side(self):
        state,c = one([(5,6,3,0),(15,21,6,1),(21,22,3,0)])
        self.assertEqual(state,'miss')
        self.assertEqual((c['pending_before'],c['pending_pair']),(1,0))

    def test_older_correct_cannot_survive_newer_unknown(self):
        for at in (16,17,18):
            state,c = one([(5,at,3,0),(15,17,6,0),(21,23,4,0)])
            self.assertEqual((state,c['hit'],c['held_before']),('miss',1,0))

    def test_request_on_boundary_not_inside(self):
        state,c = one([(0,3,3,0),(20,21,4,0),(22,23,4,0)])
        self.assertEqual((state,c['hit'],c['held_before']),('miss',1,0))
        state,c = one([(7,8,3,0),(20,21,4,0)])
        self.assertEqual((state,c['hit'],c['held_before']),('miss',0,1))

    def test_expiry_left_limit(self):
        for delta,expected in [(0,'pending'),(1,'miss')]:
            t = p.DUE+10+delta
            state,_ = one([(10,11,3,0),(t-1,t+1,3,1),(t+2,t+3,4,0)],t)
            self.assertEqual(state,expected)

    def test_tied_new_answers_and_short_phase(self):
        state,c = one([(5,7,3,0),(21,25,4,0),(23,25,6,0)])
        self.assertEqual((state,c['hit']),('miss',0))
        rows = [(5,7,3,0),(21,25,4,0),(26,27,5,0)]
        a,b = list(p.analyze([0,20,25],[3,4,5],rows))
        self.assertEqual((a[2]['hit'],b[2]['hit'],b[2]['strict_pair']),(0,1,0))

    def test_fractional_transition_and_deadline(self):
        from decimal import Decimal
        at = Decimal('20.00000000001')
        for lag,expected in [(p.DUE,'strict'),(p.DUE+1,'miss')]:
            state,_ = one([(5,20,3,0),(22,20+lag,4,0)],at)
            self.assertEqual(state,expected)

    def test_invalid_input(self):
        for rows in ([(3,2,2,0)],[(1,2,3,0),(1,3,3,1)],[(1,2,8,0)],[(2,3,4,3)]):
            with self.assertRaises(ValueError):
                one(rows)
        with self.assertRaises(ValueError):
            one([],change=0)


class Evidence(unittest.TestCase):
    def test_original_and_receiver_totals(self):
        data = json.loads((p.HERE/'pending102_result.json').read_bytes())['methods']
        old = json.loads((p.HERE/'duration101_result.json').read_bytes())
        self.assertEqual(set(data),{'agree','combo'})
        for model,item in data.items():
            for grid in ('initial','dense'):
                row = item['schedules'][grid]['all']
                ref = old[model][grid]['transitions']['all']
                self.assertEqual((row['n'],row['hit'],row['strict_pair']),
                                 (ref['n'],ref['hit'],ref['paired']))
                self.assertEqual(row['held_pair'],row['strict_pair']+row['pending_pair'])
                self.assertEqual(row['pending_pair'],sum(
                    v[grid]['pending_pair'] for v in item['by_condition'].values()))
        for grid,strict,held in [('initial',6243,7560),('dense',4075,8807)]:
            row = data['agree']['schedules'][grid]['all']
            self.assertEqual((row['strict_pair'],row['held_pair']),(strict,held))


if __name__=='__main__':
    unittest.main()
