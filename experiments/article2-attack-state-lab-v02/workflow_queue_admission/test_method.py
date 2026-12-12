import unittest

from workflow_queue_admission.method import MAX_AGE_NS, Session


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.q = Session('client','boot1')

    def proof(self, code='A', token='j1', depth=3, stamp=1, revision=2):
        return ['client','boot1',code,token,depth,stamp,revision]

    def deliver(self, seq, stamp, rows):
        return self.q.receive('client','boot1',seq,stamp,stamp+1,rows)

    def test_incomplete_start_requires_scoped_receipt(self):
        self.deliver(10,8,[('A','j1',2,None)])
        self.assertEqual(self.q.decide(10)['basis']['A'],'missing_admission_unresolved')
        self.deliver(10,11,[('A','j1',2,self.proof())])
        self.assertEqual(self.q.decide(12)['point']['A'],0)
        nxt = self.q.decide(13)
        self.assertEqual(nxt['point']['A'],1)
        self.assertEqual(nxt['basis']['A'],'admission_three')
        self.assertEqual(nxt['admission_quality']['A'],{'verified':1})
        self.deliver(11,14,[])
        self.assertEqual(self.q.decide(16)['point']['A'],0)

    def test_wrong_binding_and_future_receipt_do_not_supply_missing_birth(self):
        for field,value in [(0,'other'),(1,'boot0'),(2,'B'),(3,'j2'),(4,1),(4,True),(5,30),(6,11)]:
            with self.subTest(field=field,value=value):
                q = Session('client','boot1')
                proof = self.proof()
                proof[field] = value
                q.receive('client','boot1',10,10,11,[('A','j1',2,proof)])
                row = q.decide(12)
                self.assertEqual(row['point']['A'],0)
                self.assertTrue(row['basis']['A'].endswith('_unresolved'))
                self.assertNotIn('verified',row['admission_quality']['A'])

    def test_four_at_birth_and_overlapping_two_plus_one(self):
        self.deliver(10,8,[('A','j1',3,self.proof(depth=4)),
                           ('B','j2',2,self.proof('B','j2',2)),('B','j3',1,self.proof('B','j3',1))])
        self.assertEqual(self.q.decide(10)['point'],{'A':0,'B':0})

    def test_missing_proof_preserves_independent_contiguous_birth(self):
        self.deliver(0,0,[])
        self.deliver(1,2,[('A','j1',3,None)])
        self.assertEqual(self.q.decide(4)['basis']['A'],'witnessed_birth_three')

    def test_cached_admission_does_not_keep_dead_or_stale_token_alive(self):
        p = self.proof()
        self.deliver(10,8,[('A','j1',2,p)])
        self.assertEqual(self.q.decide(10)['point']['A'],1)
        self.assertEqual(self.q.decide(20+MAX_AGE_NS)['point']['A'],0)
        self.deliver(23,MAX_AGE_NS+30,[('A','j1',1,None)])
        self.assertEqual(self.q.decide(MAX_AGE_NS+32)['point']['A'],0)
        self.assertEqual(self.q.receive('stranger','boot1',24,MAX_AGE_NS+33,MAX_AGE_NS+34,
                                        [('A','j1',1,p)]),'foreign_binding')

    def test_conflicting_verified_admission_is_quarantined(self):
        self.deliver(10,8,[('A','j1',2,self.proof())])
        self.assertEqual(self.q.decide(10)['point']['A'],1)
        self.deliver(10,11,[('A','j1',2,self.proof(depth=4))])
        out = self.q.decide(13)
        self.assertEqual(out['basis']['A'],'conflict_admission_unresolved')
        self.assertEqual(out['point']['A'],0)
