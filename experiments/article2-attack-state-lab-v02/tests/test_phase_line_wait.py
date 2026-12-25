import unittest

from phase_line_wait import WaitSupport, WINDOW_NS
from phase_line_size import ALL, Line


class WaitTests(unittest.TestCase):
    def setUp(self):
        self.x = (Line(5,10,186),)
        self.y = self.x+(Line(40,50,186),)
        self.late = WINDOW_NS + 10
        self.model = WaitSupport("server", [
            (self.x,self.late-1,(),0,((),)),
            (self.x,self.late-1,(),1,((),)),
            (self.x,self.late,(),1,((),)),
            (self.y,self.late,(False,),0,((),())),
        ])

    def obs(self, x, cut, bits=(), full=True, schema="server"):
        return tuple(v.phases for v in self.model.evaluate(
            x,cut,bits,complete=full,schema=schema))

    def test_boundary_and_ambiguity_after_loss(self):
        self.assertEqual(self.obs(self.x,self.late-1),(3,3,3))
        self.assertEqual(self.obs(self.x,self.late),(3,2,3))
        self.assertEqual(self.obs(self.x,self.late+WINDOW_NS),(3,ALL,ALL))

    def test_absence_does_not_confer_purpose(self):
        self.assertEqual(self.obs((),self.late),(ALL,)*3)
        self.assertEqual(self.obs(self.x,self.late,full=False),(ALL,)*3)
        self.assertEqual(self.obs(self.x,self.late,schema="other"),(ALL,)*3)
        self.assertEqual(self.obs(self.x,self.late,None),(3,ALL,ALL))

    def test_later_stages_do_not_use_age(self):
        self.assertEqual(self.obs(self.y,51,(False,)),(1,)*3)
        self.assertEqual(self.obs(self.y,5*self.late,(False,)),(1,)*3)
        self.assertEqual(self.obs(self.y,51,(True,)),(ALL,)*3)
        self.assertEqual(self.obs(self.y,50,(False,)),(ALL,)*3)

    def test_inconsistent_augmentation(self):
        z = self.y + (Line(52,54,10),)
        for loss in ((), ((True,),(True,),(True,)), ((False,),(True,),(False,))):
            with self.assertRaises(ValueError):
                WaitSupport("server",[(z,60,(False,True),3,loss)])

    def test_no_confirmation_from_augmented_examples_alone(self):
        only = WaitSupport("server",[(self.y,80,(True,),3,((),()))])
        answers = only.evaluate(self.x,80,(),schema="server",complete=True)
        self.assertEqual(tuple(a.phases for a in answers),(ALL,)*3)


if __name__ == "__main__":
    unittest.main()
