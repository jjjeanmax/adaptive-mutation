"""Fictitious timelines and consistency checks on saved passive summaries."""
from decimal import Decimal as D, localcontext
from itertools import product
import unittest

import ceiling116 as c


T = 4*c.STEP


def response(i, at, q, delay=0):
    return ((i+4)*c.STEP, at, 6, delay, q)


class Hold(unittest.TestCase):
    def test_equal_arrival_newest_and_expiration(self):
        instant = T+c.STEP
        rows = [response(0, instant, 0, 1), response(1, instant, 6)]
        t, w = c.recount(rows, ([1], [0]), instant+c.DUE+9)
        self.assertEqual(list(w), [1])
        self.assertEqual(t[0]['absent'], instant-1+9)
        self.assertEqual(t[0]['uncertain'], c.DUE)

    def test_older_does_not_replace_an_expired_response(self):
        rows = [response(0, T+c.DUE+c.STEP+10, 3), response(1, T+c.STEP, 0)]
        self.assertEqual(list(c.moments(rows)), [(T+c.STEP, 1)])
        d, w = c.recount(rows, ([0], [3]), T+c.DUE+c.STEP+60)
        self.assertEqual(d[3]['correct'], 0)
        self.assertEqual(d[3]['wrong'], c.DUE)
        self.assertEqual(list(w), [1])

    def test_cut_to_zero_never_restores_prior_state(self):
        j = T+c.STEP
        rows = [response(0,T,4), response(1,j,3)]
        old, w = c.recount(rows, ([0], [4]), j+100)
        delta, count = c.affected(c.table(), [(j, w[1])], ('receipt', 0))
        old[4].update(delta[4])
        self.assertEqual(count, 1)
        self.assertEqual(old[4]['correct'], c.STEP)
        self.assertEqual(old[4]['wrong'], 0)
        self.assertEqual(old[4]['absent'], T+100)

    def test_decimal_transition_and_horizon(self):
        with localcontext() as ctx:
            ctx.prec = 60
            edge = D(T) + D('14.0000000000000001')
            t, w = c.recount([response(0, T, 2)], ([0, edge], [2, 0]), T+20)
            self.assertEqual(t[2]['correct'], edge-T)
            self.assertEqual(t[0]['wrong'], T+20-edge)
            self.assertEqual(c.limit(w[0], 'no_wrong'), edge)
            self.assertEqual(c.limit(w[0], 'keep_correct'), edge)
            self.assertEqual(c.limit(w[0], 'equal_cost'), edge)

    def test_no_visible_hold_for_outside_or_expired(self):
        t, w = c.recount([response(0,T+c.DUE,3), response(1,T+c.DUE+1,3)],
                         ([0], [3]), T+c.DUE+1)
        self.assertFalse(w)
        self.assertEqual(t[3]['absent'], T+c.DUE+1)

    def test_oracle_prefixes_vs_brute_force(self):
        for sequence in product(('correct', 'wrong'), repeat=5):
            parts = [(3, value, j, j+1) for j, value in enumerate(sequence)]
            choices = [(sequence[:i].count('correct'), sequence[:i].count('wrong'), i)
                       for i in range(len(sequence)+1)]
            for method, objective in (
                ('no_wrong', lambda row: (-row[1], row[0])),
                ('keep_correct', lambda row: (row[0], -row[1])),
                ('equal_cost', lambda row: (row[0]-row[1], -row[1]))
            ):
                self.assertEqual(c.limit(parts, method), max(choices, key=objective)[2])

    def test_guarded_fixed_bound(self):
        rows = [(0, [(0, 'wrong', 8, 24)])]
        delta = c.table()
        delta[0].update(wrong=9, uncertain=-9)
        delta[3].update(wrong=-7, correct=7)
        self.assertEqual(c.fixed(delta, rows, 'receipt', ()), 14)
        self.assertEqual(c.fixed(delta, rows, 'receipt', (0, 4)), 7)
        self.assertEqual(c.fixed(delta, rows, 'cut', (0, 4)), 15)

    def test_constant_wrong_without_accelerations(self):
        t = c.table()
        t[2].update(wrong=1, correct=-1)
        self.assertIsNone(c.fixed(t, [], 'cut', ()))
        self.assertEqual(c.fixed(c.table(), [], 'cut', ()), c.DUE)

    def test_later_or_wrong_kind_not_an_acceleration(self):
        for call in (response(0, T, 0), response(0, T+2*c.STEP, 2)):
            with self.assertRaises(ValueError):
                c.acceleration([response(0,T+c.STEP,6,1)], [call])

    def test_saved_accounting_against_common(self):
        saved, old = c.read('ceiling116_result'), c.read('common115_result')
        for mode, r in saved.items():
            baseline = old[mode]['comparison']['confirm']
            self.assertEqual(r['trace'], old[mode]['trace'])
            for cell, src in zip(r['linked_minus_confirm_ns']['phases'], baseline['phases'],
                                 strict=True):
                for key in c.FIELDS:
                    self.assertEqual(D(cell[key]), D(src['delta_ns'][key]))
            self.assertEqual(r['counts']['wrong_before_correct'], 0)
            ceilings = r['oracle_minus_confirm_ns']
            self.assertEqual(ceilings['no_wrong'], ceilings['keep_correct'])
            self.assertEqual(ceilings['no_wrong'], ceilings['equal_cost'])
            for clock in ('cut', 'receipt'):
                fixed = r['fixed_minus_confirm_ns'][clock]['all_q0_q4']
                for entry in (fixed['total'], fixed['phases'][0], fixed['phases'][4]):
                    self.assertLessEqual(D(entry['wrong']), 0)
                self.assertLess(D(fixed['total']['correct']), 0)


if __name__ == '__main__':
    unittest.main()
