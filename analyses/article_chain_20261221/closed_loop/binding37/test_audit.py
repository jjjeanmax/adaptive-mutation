from copy import deepcopy
from unittest import TestCase
from audit import audit, read, report, SEALS


class Archive(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sessions,cls.db = read('observed')

    def test_nodes(self):
        for node in SEALS:
            out = report(audit(*read(node)))
            joint = out['joint']
            self.assertEqual(joint['applied']['passed_phases'], [])
            self.assertEqual(joint['applied']['passed_modes'],['clean','lost_d','lost_f'])
            self.assertEqual(joint['transitions']['changes']['nonzero'],400)
            self.assertEqual(joint['transitions']['changes']['both'],120 if node=='observed' else 115)
            self.assertEqual(joint['applied']['counts']['total'],
                             [1200,800,2000] if node=='observed' else [1178,786,2036])
            self.assertEqual(out['open']['applied']['counts']['total'],[0,0,4000])
            self.assertEqual(out['timing']['age'][2],2 if node=='observed' else 74)

    def setUp(self):
        self.item = deepcopy(next(s for s in self.sessions if s[0][2]=='clean'))
        self.plan, self.frames, self.refs, self.acks = self.item
        self.row = self.frames[0]['frame']['rows'][0]

    def reject(self,db=None):
        with self.assertRaises(ValueError):
            audit([self.item], db or self.db)

    def test_post_hoc_plan(self):
        self.plan[0][2] ^= 1
        self.reject()

    def test_wrong_reported_version(self):
        self.frames[1]['frame']['rows'][0]['key'][4]='1'
        self.reject()

    def test_timing(self):
        self.acks[0]['applied'] = self.acks[0]['received']-1
        self.reject()

    def test_mixed_alias(self):
        a,b = self.refs[0]['records']['header'][:2]
        a['cell'],b['cell'] = b['cell'],a['cell']
        self.reject()

    def test_swap_readback(self):
        orders,offers,products = self.db
        x,y = self.row['order']['cells']
        self.reject((orders,offers,products | {x:products[y],y:products[x]}))

    def test_command_must_be_redeemed(self):
        orders,offers,products = self.db
        for ticket in self.row['service']['tickets']:
            self.reject((orders,offers | {ticket:offers[ticket][:-1]+[None]},products))

    def test_changed_ack(self):
        self.acks[0]['answers'][0]['joint'] = []
        self.reject()

    def test_relabelled_condition(self):
        self.plan[2] = 'registry'
        self.reject()

    def test_reference_independent_of_sent(self):
        self.row['order']['assigned']='invalid'
        self.reject()
