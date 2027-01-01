import unittest

from phase_recovery463c import Owner,Latch


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.owner = Owner()
        self.a,self.b = (3,1,7),(3,1,8)
        self.owner.register(self.a,0)
        self.owner.child(self.a,1)
        self.owner.register(self.b,0)
        self.flags = (True,False,True)

    def test_completion_cannot_be_reopened(self):
        self.assertFalse(self.owner.done(self.a,0))
        self.assertEqual(self.owner.snapshot(self.a),(self.a,1))
        self.assertTrue(self.owner.done(self.a,1))
        self.assertEqual(self.owner.snapshot(self.a),(self.a,0))
        with self.assertRaises(ValueError):
            self.owner.child(self.a,2)
        with self.assertRaises(ValueError):
            self.owner.register(self.a,0)
        with self.assertRaises(ValueError):
            self.owner.done(self.a,0)

    def test_owner_lost_or_child_alive(self):
        latch = Latch(self.a,self.flags,'recover')
        self.assertFalse(latch.reconcile(self.owner.snapshot(self.a,available=False)))
        self.assertFalse(latch.reconcile(self.owner.snapshot((3,1,0))))
        self.assertFalse(latch.reconcile((self.a,False)))
        self.assertFalse(latch.reconcile(self.owner.snapshot(self.a)))
        self.assertFalse(latch.notice('write',self.a))
        self.assertEqual(latch.read(self.a),self.flags)

    def test_restart_after_missed_last_message(self):
        self.owner.done(self.a,1)
        self.owner.done(self.a,0)
        r = Latch(self.a,self.flags,'recover')
        p = Latch(self.a,self.flags,'push')
        self.assertTrue(r.reconcile(self.owner.snapshot(self.a)))
        self.assertFalse(r.reconcile(self.owner.snapshot(self.a)))
        self.assertFalse(p.reconcile(self.owner.snapshot(self.a)))
        self.assertFalse(any(r.read(self.a)))
        self.assertTrue(any(p.read(self.a)))

    def test_reused_number_is_not_a_binding(self):
        r = Latch(self.a,self.flags,'recover')
        n = Latch(self.a,self.flags,'number')
        self.owner.done(self.b,0)
        self.assertFalse(any(r.read(self.b)))
        self.assertTrue(any(n.read(self.b)))
        self.assertFalse(r.reconcile(self.owner.snapshot(self.b)))
        self.assertFalse(r.notice('close',self.b))
        self.assertTrue(n.notice('close',self.b))
        self.assertEqual(r.read(self.a),self.flags)


if __name__=='__main__':
    unittest.main()
