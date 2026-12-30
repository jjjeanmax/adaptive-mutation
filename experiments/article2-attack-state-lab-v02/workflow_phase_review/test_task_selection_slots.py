import unittest

from .task_selection_slots import Ranking, Arguments, Roster, Resolve
from .test_task_selection import POLICY, FRAME


class SlotTests(unittest.TestCase):
    def test_change_and_loss(self):
        r=Ranking(((1,0),(-1,0)),((-2,0),(1,3)))
        replacement=Ranking(r.lines[::-1],r.intervals)
        t=Roster(r)
        a=Arguments(POLICY,FRAME.arguments)
        b=Arguments(POLICY,FRAME.arguments[::-1])
        k=object()
        for model,arg,cell,role,expected in [(r,a,0,1,6),(r,a,1,1,2),(r,b,1,1,4),
            (r,b,1,None,5),(replacement,b,1,1,2),(r,b,1,0,1),(r,b,False,1,63),
            (r,b,9,1,63),(r,b,0,True,63),(r,None,0,1,63)]:
            obs=Resolve(k,t)
            obs.submit(k,model,arg,cell,role)
            self.assertEqual(obs.mask,expected)
            with self.assertRaises(ValueError):
                obs.submit(k,model,arg,cell,role)

    def test_registration(self):
        for intervals in [((0,5),(5,9)),((0,5),(7,9)),((False,1),),()]:
            with self.assertRaises(ValueError):
                Ranking(FRAME.lines,intervals)
        with self.assertRaises(ValueError):
            Arguments(POLICY,((9,9),(9,6)))
        r=Ranking(FRAME.lines,((0,5),))
        obs=Resolve(object(),Roster(r))
        obs.submit(object(),r,Arguments(POLICY,FRAME.arguments),0,1)
        self.assertEqual(obs.mask,63)
