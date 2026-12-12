import unittest

from workflow_queue_lineage.method import MAX_AGE_NS, Session


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.session = Session('registered', 'epoch-1')

    def send(self, seq, at, *items, **kwargs):
        return self.session.receive('registered', 'epoch-1', seq, at, at+1, list(items), **kwargs)

    def test_only_one_transaction_of_observed_size_three_qualifies(self):
        self.send(0, 0)
        self.send(1, 2, ('A','two',2), ('A','one',1), ('B','long',4))
        self.assertEqual(self.session.decide(4)['point'], {'A':0,'B':0})
        self.send(2, 5, ('A','three',3), ('A','two',1), ('B','long',3))
        self.assertEqual(self.session.decide(7)['point'], {'A':1,'B':0})
        self.send(3, 8, ('A','three',1), ('A','two',1), ('B','long',1))
        self.assertEqual(self.session.decide(10)['point'], {'A':1,'B':0})
        self.send(4, 11, ('A','two',1))
        self.assertEqual(self.session.decide(13)['point'], {'A':0,'B':0})

    def test_start_unknown_until_observed_new_birth(self):
        self.send(91, 0, ('B','mid',3))
        self.assertTrue(self.session.decide(2)['basis']['B'].endswith('_unresolved'))
        self.send(92, 3, ('B','mid',2), ('B','new',3))
        self.assertEqual(self.session.decide(5)['point']['B'], 1)
        self.send(93, 6, ('B','mid',1))
        self.assertEqual(self.session.decide(8)['point']['B'], 0)
        self.assertTrue(self.session.decide(9)['basis']['B'].endswith('_unresolved'))

    def test_foreign_binding_and_source_gap(self):
        self.send(0, 0)
        self.session.decide(2)
        for sid,epoch in [('foreign','epoch-1'),('registered','epoch-0')]:
            self.assertEqual(self.session.receive(sid,epoch,1,3,4,[('A','id',3)]),'foreign_binding')
        self.assertEqual(self.session.decide(5)['point']['A'],0)
        self.send(2, 6, ('A','id',3))
        self.assertEqual(self.session.decide(8)['basis']['A'],'revision_gap_unresolved')
        self.assertEqual(self.session.decide(8 + MAX_AGE_NS)['basis']['A'],'stale_snapshot')
        self.send(3, MAX_AGE_NS+12, ('A','id',2))
        self.assertEqual(self.session.decide(MAX_AGE_NS+15)['point']['A'],0)

    def test_arrival_on_tick_only_affects_next_tick(self):
        self.send(0, 0)
        self.send(1, 4, ('A','a',3))
        self.assertEqual(self.session.decide(5)['point']['A'],0)
        self.assertEqual(self.session.decide(6)['point']['A'],1)
        self.assertEqual(self.send(2, 4), 'late_or_invalid_ingress')
        self.send(2, 7, complete=False)
        self.assertEqual(self.session.decide(9)['basis']['A'],'incomplete_snapshot')

    def test_invalid_depth_or_conflicting_snapshot_does_not_confirm_work(self):
        self.send(0, 0)
        self.assertEqual(self.send(1, 2, ('A','broken', True)), 'malformed_snapshot')
        self.assertEqual(self.session.decide(4)['point']['A'],0)
        self.send(2, 5)
        self.send(3, 7, ('A','t',3))
        self.send(3, 9, ('A','t',1))
        self.assertEqual(self.session.decide(11)['basis']['A'],'conflicting_revision')
        self.send(3, 12, ('A','t',3))
        self.assertEqual(self.session.decide(14)['basis']['A'],'conflicting_revision')
