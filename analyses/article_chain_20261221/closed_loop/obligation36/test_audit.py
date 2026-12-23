from copy import deepcopy
import unittest

from audit import SEALS, archives, replay, report
from bounds import certificate


class Reconciliation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sessions, cls.tables = archives('observed')

    def test_reproduce_both(self):
        for name in SEALS:
            rows = replay(*archives(name))
            out = report(rows)
            self.assertEqual(out['late'], 0)
            self.assertEqual(out['current']['agreed']['total'], [1200,400,800])
            self.assertEqual(out['final']['agreed']['total'], [800,800,800])
            self.assertEqual(out['current']['agreed']['passed'], [])
            self.assertEqual(out['current']['sender']['transitions']['both_correct'],560)
            self.assertEqual(out['owner_only'],[1200,1200])
            self.assertEqual(certificate(rows)['integer'],[1280,1280,1200])
            self.assertEqual(certificate(rows)['expected_correct_and_excluded'],
                             [(1440,120), (1920,360), (1320,120)])

    def test_no_assumption_of_balance(self):
        rows = replay(*archives('observed'))
        rows[0]['labels'][0] = 'q2' if rows[0]['labels'][0] != 'q2' else 'q5'
        with self.assertRaises(ValueError):
            certificate(rows)

    def setUp(self):
        self.item = deepcopy(next(s for s in self.sessions if s[0][2]=='direct'))
        self.plan, self.logs, self.refs, self.acks = self.item
        self.tx = self.logs[0]['rows'][0]['key'][3]

    def reject(self, tables=None):
        with self.assertRaises(ValueError):
            replay([self.item], tables or self.tables)

    def test_clock(self):
        self.acks[0]['applied'] = self.refs[0]['final'][0]['seen']+1
        self.reject()

    def test_swapped_task(self):
        self.refs[0]['jobs'].reverse()
        self.reject()

    def test_false_claim_after_decision(self):
        self.refs[0]['final'][0]['cell'] = 'foreign'
        self.reject()

    def test_declared_plan(self):
        self.plan[0][2] ^= 1
        self.reject()

    def test_changed_response(self):
        self.acks[1]['answers'][0]['agreed'] = []
        self.reject()

    def test_changed_owner(self):
        orders, offers, products = self.tables
        other = self.logs[0]['rows'][1]['key'][3]
        self.reject((orders | {self.tx:orders[other]}, offers, products))

    def test_no_reuse_of_ticket(self):
        orders, offers, products = self.tables
        spare, = [k for k,v in offers.items() if v[0] == self.tx and v[-1] is None]
        self.reject((orders, offers | {spare:offers[spare][:-1]+[1]}, products))

    def test_readback_both_writes(self):
        orders, offers, products = self.tables
        for s in ('0','1'):
            key = self.tx+s
            self.reject((orders, offers, products | {key:['other', *products[key][1:]]}))

    def test_hidden_receipt(self):
        self.logs[0]['rows'][0]['use'] = None
        self.reject()
