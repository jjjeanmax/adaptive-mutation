import unittest
from phase_pooled_handover import Assignment, Entry, Decision, UNKNOWN


class PoolTests(unittest.TestCase):
    def setUp(self):
        self.x, self.y = x, y = object(), object()
        self.a, self.b = a, b = object(), object()
        self.both = a, b
        self.entries = Entry(x,a,1), Entry(y,b,12)
        self.call = Assignment(self.entries)

    def test_delivery_on_new_context(self):
        signal = self.call.select(None,self.y,self.both)
        self.assertEqual(signal, Decision(self.b,12))
        self.assertEqual(self.call.consume(self.y,self.y,self.both,signal),signal)
        self.assertEqual(self.call.consume(self.y,self.y,self.both,signal),UNKNOWN)

    def test_independent_channel_loss(self):
        for src in (None,self.y):
            for dest in (None,self.y):
                result = self.call.select(src,dest,self.both)
                self.assertEqual(result, Decision(self.b,12) if src or dest else Decision(None,13))

    def test_no_assignment_by_silence(self):
        self.assertEqual(self.call.select(None,None,(self.a,)),Decision(None,1))
        self.assertEqual(self.call.select(None,None,()),UNKNOWN)

    def test_old_call_after_reuse(self):
        self.assertEqual(self.call.select(object(),None,self.both),UNKNOWN)
        self.assertEqual(self.call.select(self.x,None,(self.b,)),UNKNOWN)

    def test_conflicting_active_sources(self):
        self.assertEqual(self.call.select(self.x,self.y,self.both),UNKNOWN)

    def test_revocation_in_queue(self):
        out = self.call.select(None,self.x,self.both)
        self.assertEqual(self.call.consume(self.x,self.x,(self.b,),out),UNKNOWN)
        self.assertEqual(self.call.select(self.x,self.x,self.both),UNKNOWN)

    def test_stale_offer_after_replacement(self):
        out = self.call.select(None,self.x,self.both)
        self.assertEqual(self.call.consume(self.y,self.y,self.both,out),UNKNOWN)

    def test_shared_corruption_is_undetectable(self):
        target = self.call.select(self.x,self.x,self.both)
        self.assertIsNot(self.call.consume(self.x,self.x,self.both,target).job,self.b)

    def test_same_phase_two_jobs(self):
        root = Assignment((Entry(self.x,self.a,1),Entry(self.y,self.b,1)))
        self.assertEqual(root.select(None,None,self.both),Decision(None,1))

    def test_invalid_entries(self):
        e = self.entries[0]
        for rows in ((),(e,e),(e,Entry(self.y,self.a,1)),(e,Entry(self.x,self.b,1)),
                     (Entry(self.x,self.a,False),),(Entry(self.y,self.a,64),),
                     (Entry(self.x,None,1),),(Entry(self.x,self.a,0),)):
            with self.assertRaises(ValueError):
                Assignment(rows)
