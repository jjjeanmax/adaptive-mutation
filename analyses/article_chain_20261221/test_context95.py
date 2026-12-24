"""One observation can never establish a task's purpose."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from context95 import (Received, Routine, counters, describe, observe_interval, totals, tally,
                       START, STEP, read)


def get(a, b):
    return dict(source='http', occurred_s=a, received_s=b, method='GET', status=200, bytes=52)


def fragment(codes, start=0.):
    return [(start+i*.001,j) for i,j in enumerate(codes)]


class Fragments(unittest.TestCase):
    def setUp(self):
        self.word = [0,45,15,0]
        self.lex = Routine([self.word])

    def test_exact_requires_each_group(self):
        rows = fragment(self.word)+fragment(self.word,.05)
        self.assertEqual(describe(rows,self.lex), ('exact',None))
        self.assertEqual(describe(rows[:5],self.lex), ('other','residual'))
        self.assertEqual(describe([],self.lex), ('no_record',None))

    def test_joined_or_partial_cannot_qualify(self):
        self.assertEqual(describe(fragment(self.word*2), self.lex), ('other','joined_exact'))
        self.assertEqual(describe(fragment(self.word[:3]), self.lex), ('other','partial_no_residual'))
        self.assertEqual(describe(fragment(self.word)+fragment([0],.05), self.lex), ('other','residual'))

    def test_occurrence_and_receipt(self):
        rows = [get(.189,.211),get(.201,.230),get(.2,.240),get(.202,.25)]
        self.assertEqual(Received(rows).visible(Decimal(START),START+STEP),[(.2,0),(.201,0)])
        self.assertEqual(Received(rows).visible(Decimal(START)+1, START+STEP),[(.201,0)])
        self.assertRaises(ValueError, Received, rows[::-1])

    def test_unchanged_under_future_additions(self):
        rows = [get(.21,.22)]
        a = Received(rows).visible(START,START+STEP)
        b = Received(rows+[get(.22,.25),get(.249,.26)]).visible(START,START+STEP)
        self.assertEqual(a,b)

    def test_boundary_invisible_until_next_cut(self):
        group = [counters() for _ in range(6)]
        observe_interval(Received([]),self.lex,START,START,3,4,4,True,group)
        self.assertEqual(totals(group)['after_cut']['repeat_previous'], 1)

    def test_first_target_and_stale_target_are_different_cuts(self):
        record = dict(truth=[dict(time_s=0.,state=0),dict(time_s=.300,state=2)])
        log = [[1,6,6,-1,-1,-1] for _ in range(477)]
        log[3] = [1,0,0,0,800000,50000]
        log[4][1] = 2
        first, stale = [[counters() for _ in range(6)] for i in range(2)]
        tally(record, [get(.30,.36)], log, first, stale, self.lex)
        self.assertEqual(stale[2]['no_record']['repeat_previous'],1)
        self.assertEqual(first[2]['other']['residual_hit'],1)

    def test_late_call_not_timely(self):
        group = [counters() for _ in range(6)]
        observe_interval(Received([]), self.lex, START, START+STEP, 1, 0, 1, False, group)
        self.assertEqual(totals(group)['no_record']['late'],1)

    def test_saved_denominators(self):
        saved = read('context95')
        self.assertEqual(saved['dictionary_size'], 5)
        for mode, data in saved['modes'].items():
            check = read(mode+'94_check')
            self.assertEqual(check['trace'],data['trace'])
            first = data['total']['first']
            self.assertEqual(sum(row['n'] for row in first.values()),2594)
            stale = data['total']['stale']
            self.assertEqual(sum(row['n'] for row in stale.values()),check['stale']['stale'])
            self.assertEqual(stale['exact']['n']+stale['other']['n'],check['stale']['event_seen'])


if __name__ == '__main__':
    unittest.main()
