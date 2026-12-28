import unittest

import audit295u as audit
import capture295u as run


class Test295U(unittest.TestCase):
    def test_schedule(self):
        self.assertEqual(run.schedule(),audit.plan())
        self.assertEqual([x[0] for x in run.schedule()],run.prev.design())

    def test_order(self):
        for mode in run.prev.MODES:
            for n in (256,65536):
                schedules=[order for x,order in run.schedule() if x[:2]==[mode,n]]
                self.assertEqual(len(schedules),64)
                self.assertEqual(len({tuple(s) for s in schedules}),6)
                self.assertTrue(all(10<=schedules.count(s)<=11 for s in schedules))

    def test_open_generation(self):
        self.assertEqual(run.guarded(8,0,8,8),0)
        self.assertEqual(run.guarded(8,1,8,8),1)

    def test_already_closed(self):
        self.assertEqual(run.guarded(8,1,0,0),-1)

    def test_closed_before_acceptance(self):
        self.assertEqual(run.guarded(8,1,8,0),-1)

    def test_substituted(self):
        self.assertEqual(run.guarded(8,1,7,7),-1)
        self.assertEqual(run.guarded(8,1,8,9),-1)

    def test_ambiguous_value(self):
        self.assertEqual(run.guarded(8,run.prev.identify(8,[1,1],[8,1]),8,8),-1)

    def test_stale_value(self):
        self.assertEqual(run.guarded(8,run.prev.identify(8,[1,2],[7,1]),8,8),-1)

    def test_missing_value(self):
        self.assertEqual(run.guarded(8,run.prev.identify(8,[1,2],None),8,8),-1)

    def test_audit_withdrawal(self):
        self.assertEqual(audit.resolve(3,[3,0],0),-1)
        self.assertEqual(audit.resolve(3,[3,3],0),0)

    def test_audit_reopening(self):
        with self.assertRaises(ValueError):
            audit.resolve(3,[0,3],1)

    def test_strictly_after(self):
        self.assertEqual(audit.deadline(1,3,3,5,2,True,9),(0,0))

    def test_issuance(self):
        self.assertEqual(audit.deadline(1,3,4,5,3,True,9),(0,0))

    def test_arrival(self):
        self.assertEqual(audit.deadline(1,3,5,5,2,True,9),(0,0))

    def test_control(self):
        self.assertEqual(audit.deadline(1,3,4,5,2,True,3),(1,0))
        self.assertEqual(audit.deadline(1,3,4,5,2,True,4),(1,1))

    def test_registration(self):
        self.assertEqual(audit.deadline(1,3,4,5,2,False,4),(0,0))

    def test_ceiling(self):
        self.assertEqual(audit.deadline(1,4,250000002,260000000,2,True,300000000),(0,0))

    def test_pairing(self):
        self.assertEqual([audit.compare(i,j) for i in [0,1] for j in [0,1]],
                         ['neither','gain','loss','both'])


if __name__=='__main__':
    unittest.main()
