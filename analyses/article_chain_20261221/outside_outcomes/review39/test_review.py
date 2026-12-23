import unittest

from audit import capture, forecasts, report, run, seconds

T = '2026-04-30T20:18:10Z'
LATER = '2026-04-30T20:18:11Z'
YES = ('APPROVED', T, 'old', 'Bot', False, True)
GONE = ('DISMISSED', *YES[1:])
CUT = seconds(T)


class ReplayTests(unittest.TestCase):
    def test_strict_prefix(self):
        for lag in (-1, 0):
            self.assertEqual(forecasts([YES], [], CUT + lag)['checked'], {None})
        self.assertEqual(forecasts([YES], [], CUT + 1)['checked'], {'old'})
        later = ('APPROVED', LATER, 'new', 'Bot', False, True)
        self.assertEqual(forecasts([YES, later], [], CUT + 1), forecasts([YES], [], CUT + 1))

    def test_dismissal_not_backdated(self):
        withdrawn = [(LATER, 'approved', T, 'old', None)]
        self.assertEqual(forecasts([GONE], withdrawn, CUT+1), forecasts([YES], [], CUT+1))
        self.assertEqual(forecasts([GONE], withdrawn, CUT+2),
                         {'last': {'old'}, 'checked': {None}})
        change = [(LATER, 'changes_requested', T, 'old', None)]
        self.assertEqual(forecasts([GONE], change, CUT+1)['last'], {None})

    def test_missing_dismissal_is_uncertainty(self):
        self.assertEqual(forecasts([GONE], [], CUT+2)['checked'], {'old', None})
        second = ('APPROVED', LATER, 'new', 'Bot', False, True)
        self.assertEqual(forecasts([GONE, second], [], CUT+2)['checked'], {'new'})

    def test_missing_revision_is_not_assumed_safe(self):
        comment = ('COMMENTED', LATER, None, 'User', True, False)
        self.assertEqual(forecasts([YES, comment], [], CUT+2)['checked'], {'old', None})
        self.assertEqual(forecasts([YES, comment], [], CUT+2, True)['checked'], {'old'})
        with self.assertRaises(ValueError):
            forecasts([('APPROVED', *comment[1:])], [], CUT+2)

    def test_tied_approvals_do_not_use_iteration_order(self):
        other = ('APPROVED', T, 'new', 'Bot', False, True)
        for pair in ([YES, other], [other, YES]):
            self.assertEqual(forecasts(pair, [], CUT+1)['last'], {None})

    def test_permutation_and_equal_inline_timestamps(self):
        for r in capture.verify()['events.json']['rows']:
            other = dict(r, reviews=r['reviews'][::-1], dismissals=r['dismissals'][::-1])
            self.assertEqual(report(r), report(other))
        row = dict(r, inline=[(r['merged'], False)])
        self.assertEqual(report(row)['inline'], [0, 1, 0])

    def test_endogen_outcome_unavailable_at_cut(self):
        result = run()
        self.assertTrue(result['revert_tree_restored'])
        control = result['all']
        for n in (556, 557, 563, 564, 566):
            self.assertEqual(control[n]['checked'], ['hold']*3)
            self.assertEqual(control[n]['last'], ['hold']*3)
        self.assertEqual(control[563]['inline'], [0, 0, 10])
        self.assertEqual(control[563]['span'], [146, 149])

    def test_lightspeed_neighbors_and_missing_sources(self):
        result = run()
        for source in ('CodeRabbit', 'all'):
            rows = result[source]
            for n in (3685, 3665, 3690, 3689):
                first = 'same' if n == 3690 else 'hold'
                self.assertEqual(rows[n]['checked'], [first, 'same', 'same'])
                self.assertEqual(rows[n]['last'], ['different' if n == 3665 else first, 'same', 'same'])
            for n in (3682, 3604):
                self.assertEqual(rows[n]['possible_match'], [False]*3)
                self.assertEqual(rows[n]['last'], ['ambiguous']*3)
                self.assertEqual(rows[n]['checked'], ['hold' if source == 'all' else 'ambiguous']*3)
