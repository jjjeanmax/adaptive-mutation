import unittest

from phase_previous_action import DUE, KEEP, PreviousAction


class PreviousActionTests(unittest.TestCase):
    def setUp(self):
        self.lane = PreviousAction()

    def call(self, t, code=6, method=0, retain=True):
        return self.lane.enter(t,method,code,retain=retain,bound=True)

    def commit(self, phase=4):
        self.call(0,phase,1)
        self.lane.returned(10,0,200,bound=True)

    def test_short(self):
        self.commit()
        self.assertEqual(self.call(15,3),(3,5,5,3))
        self.assertEqual(self.call(20),(6,5,5,5))
        self.assertEqual(self.call(25,1),(1,)*4)
        self.assertEqual(self.call(30,0),(0,)*4)
        self.assertEqual(self.call(40),(6,)*4)

    def test_symmetric(self):
        self.commit(2)
        self.assertEqual(self.call(15,5),(5,5,3,5))
        self.assertEqual(self.call(25),(6,6,3,3))

    def test_get_only(self):
        self.commit()
        self.assertEqual(self.call(20,6,1),(6,)*4)
        self.assertEqual(self.call(30),(6,)*4)

    def test_reject_pending(self):
        self.call(0,4,1)
        self.assertEqual(self.call(20),(6,)*4)

    def test_negative_return(self):
        self.call(0,4,1)
        self.lane.returned(10,0,403,bound=True)
        self.assertEqual(self.call(20),(6,)*4)

    def test_no_opening(self):
        self.commit()
        self.lane.returned(20,15,200,bound=True)
        self.assertEqual(self.call(25),(6,)*4)

    def test_no_retain(self):
        self.call(0,4,1,False)
        self.assertEqual(self.call(15),(6,)*4)

    def test_lost_start_does_not_refresh(self):
        self.commit()
        self.call(DUE,6,0,False)
        self.assertEqual(self.call(DUE+1),(6,)*4)

    def test_no_extension(self):
        self.commit()
        for i in range(DUE,KEEP+1,DUE):
            self.assertEqual(self.call(i),(6,5,5,5))
        self.assertEqual(self.call(KEEP+1),(6,)*4)

    def test_reject_unbound(self):
        self.commit()
        with self.assertRaises(ValueError):
            self.lane.enter(30,0,6,retain=True,bound=False)
        with self.assertRaises(ValueError):
            self.call(31)

    def test_reject_out_of_order(self):
        self.commit()
        with self.assertRaises(ValueError):
            self.lane.returned(20,0,200,bound=True)
