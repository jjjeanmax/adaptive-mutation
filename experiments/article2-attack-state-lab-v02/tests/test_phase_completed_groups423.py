import unittest

from phase_attempt_window405 import Limit
from phase_completed_groups423 import CompletedGroups, effect


class CompletionTests(unittest.TestCase):
    def setUp(self):
        epoch = object()
        self.m = CompletedGroups(epoch, Limit(epoch, 10_000), Limit(epoch, 20_000))
        self.at = self.rank = 0

    def edge(self, group='', lost=False, gap=3000):
        for op in group:
            code = 401 if op=='!' else 200
            typ = {'O':'session', 'J':'session', 'H':'ticket','C':'items'}.get(op, '-')
            self.at += 1
            self.m.completed(self.rank,'O' if op=='!' else op,None if lost else code,
                             typ,True,self.at)
            self.rank += 1
        self.at += 1
        answer = self.m.pause(self.at)
        self.at += gap
        self.m.resume(self.at)
        return answer

    def test_consumed_fields(self):
        for op,key,kind in [('O','session','session'),('J','session','session'),
                             ('C','items','items'),('H','capability','ticket')]:
            self.assertEqual(effect(op,{key:['a'] if op=='C' else 'a'}),kind)
            for x in ('',None,[],1,{}):
                self.assertEqual(effect(op,{key:x}),'-')
        self.assertEqual(effect('G',{'session':'a'}),'-')
        self.assertEqual(effect('C',None),'-')

    def test_delivered_with_missing_codes(self):
        self.edge('!',True)
        self.assertEqual(self.edge('O',True),(None,8,8))
        self.assertEqual(self.edge('O'),(None,)*3)

    def test_immediate_pair_only(self):
        self.edge('!')
        self.assertFalse(any(self.edge('GO')))
        self.edge('!')
        self.assertEqual(self.edge('O'),(8,)*3)

    def test_transport_loss(self):
        self.m.completed(0,'O',None,'-',False,1)
        self.m.pause(2)
        self.m.resume(3)
        self.at,self.rank = 3,1
        self.assertFalse(any(self.edge('O')))

    def test_fifth_and_bound(self):
        self.edge()
        for _ in range(4):
            self.assertFalse(any(self.edge('C')))
        self.assertEqual(self.edge('C'),(16,None,16))
        self.assertFalse(any(self.edge('C')))
        self.assertEqual(self.edge('C'),(None,16,None))
        self.assertFalse(any(self.edge('C')))

    def test_only_issued_once_across_many_calls(self):
        self.edge()
        hands = [self.edge('HJ',True) for _ in range(17)]
        self.assertEqual([i for i,v in enumerate(hands) if v[2]==32],[4])
        self.assertEqual([i for i,v in enumerate(hands) if v[1]==32],[6])
        self.assertFalse(any(v[0] for v in hands))
        self.edge('H')
        self.assertFalse(any(self.edge('J')))

    def test_wait_before_start_required(self):
        for _ in range(8):
            self.assertFalse(any(self.edge('C')))
        self.edge('J')
        self.assertEqual([self.edge('C') for _ in range(5)][-1],(16,None,16))

    def test_rank_gap_and_revoke(self):
        with self.assertRaises(ValueError):
            self.m.completed(1,'O',200,'session',True,1)
        with self.assertRaises(ValueError):
            self.edge('C')

    def test_missing_pause_exit(self):
        self.m.pause(0)
        with self.assertRaises(ValueError):
            self.m.pause(1)

    def test_epoch(self):
        epoch = object()
        with self.assertRaises(ValueError):
            CompletedGroups(epoch,Limit(epoch,1000),Limit(object(),2000))

    def test_crossed_type_and_clock_refused(self):
        with self.assertRaises(ValueError):
            self.m.completed(0,'C',200,'session',True,2)
        self.setUp()
        self.m.pause(2)
        with self.assertRaises(ValueError):
            self.m.resume(2)

    def test_same_input_keeps_same_answer(self):
        for _ in range(2):
            self.setUp()
            self.edge('!',True)
            self.assertEqual(self.edge('O'),(None,8,8))
