from copy import deepcopy
import json
import unittest

import launch54
import driver54
from workflow_phase_review.task_obligation import decide, usable


class Statement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = launch54.HERE.parent / 'delegation53' / 'internal'
        grid = json.loads((source / 'grid.json').read_bytes())
        with (source/'events.jsonl').open() as ev, (source/'received.jsonl').open() as rc:
            for i, (a, b) in enumerate(zip(ev, rc)):
                if grid[i // 4][1] == 'issuer_error':
                    row = json.loads(a)
                    cls.sample = row['obs'], row['result'], json.loads(b)
                    return
            raise AssertionError('no conflicting source')

    def setUp(self):
        self.data, self.result, self.rc = deepcopy(self.sample)
        r = self.result
        self.tick = r['reply']['answer']['tick']
        auth = r['authority']
        order = self.data['assignment']
        a = order['allowed']
        b, = set(order['accounts']) - {a}
        scope = {k:order[k] for k in ('key','part','path','accounts')}
        self.row = dict(scope,at=auth['register']['at']+1,
                        balances=[[a,7,3],[b,10,10]],cancelled=False)
        r['debt'] = dict(at=auth['at'], statement=self.row)
        self.args = self.data, r['review'], r['effect'], r['need'], auth, r['debt'], self.tick

    def choice(self):
        return decide(*self.args, exercise=True)

    def use(self, final=None):
        rc = self.rc
        r = self.result
        r['reply'] = self.choice()
        debt = dict(at=rc['final_authority']['at'], statement=self.row if final is None else final)
        return usable(self.data,r,rc['received'],rc['last'],rc['final_need'],
                      rc['final_authority'],debt,rc['use'])

    def test_correction_only_in_exercise(self):
        ans = self.choice()
        self.assertNotEqual(ans['answer']['phases'], ans['before'])
        self.assertEqual(ans['answer']['reason'], 'obligation')
        self.assertEqual(len(ans['veto']), 2)
        self.assertTrue(self.use())
        self.assertEqual(decide(*self.args), ans['public'])
        self.assertEqual(ans['veto'], ans['public']['phases'])
        self.assertIn('q0', ans['public']['phases'])
        for key in ('public', 'answer'):
            self.assertFalse(ans[key]['automatic_defender_action_authorized'])

    def test_no_late_change(self):
        self.assertFalse(self.use(dict(self.row,cancelled=True)))
        self.assertFalse(self.use(dict(self.row,part=3-self.row['part'])))
        self.assertFalse(self.use(dict(self.row,at=self.row['at']+1)))

    def test_unreliable_debt(self):
        for field, altered in [('part',True), ('part',3-self.row['part']), ('path','other'),
                               ('cancelled',0), ('cancelled',True),
                               ('at',self.result['authority']['request']['at']),
                               ('at',self.result['authority']['register']['at'])]:
            self.result['debt']['statement'] = dict(self.row, **{field:altered})
            self.assertEqual(self.choice()['answer']['reason'], 'disputed')
            self.assertFalse(self.use())

    def test_balances(self):
        for pair in ((7,10), (6,9), (True,10), (2,11), (-1,10)):
            for rec,paid in zip(self.row['balances'],pair):
                rec[2] = paid
            self.assertEqual(len(self.choice()['answer']['phases']), 2)

    def test_strict_cutoff_and_missing(self):
        self.result['debt']['at'] = self.tick
        self.assertEqual(len(self.choice()['answer']['phases']), 2)
        self.result['debt']['statement'] = None
        self.assertEqual(len(self.choice()['answer']['phases']), 2)

    def test_common_fault_is_not_detected(self):
        x, y = self.row['balances']
        x[2], y[2] = 7, 9
        self.assertEqual(self.choice()['answer']['phases'], self.choice()['before'])
        self.assertTrue(self.use())

    def test_grid(self):
        grid = driver54.grid()
        self.assertEqual(len(grid), 2560)
        self.assertEqual(len(set(map(json.dumps,grid))), len(grid))
