from unittest import TestCase

from phase_gap476d import Gap
from phase_transfer476 import Transfer, Exceptions


class Base:
    rows = [dict(H=(16,{None:0}), C=(1,{409:1,None:0}), G=(1,{200:0})),
            dict(H=(16,{None:0}), C=(1,{409:1,None:0}), G=(1,{200:0}))]


def model():
    lines = [[('H',200,4),('H',409,4),('C',409,1),('G',200,1)],
             [('C',409,0),('G',200,0)]]
    carry = Transfer(Base(),Exceptions([lines,lines]))
    return Gap(Base(),carry,lines)


class GapTest(TestCase):
    def test_prior_only(self):
        for r,v,w in [('carry',1,1),('guard',3,2),('force',2,2),('defer',1,2)]:
            x=model().start(r)
            self.assertEqual(x.begin('H'),16)
            x.finish(None)
            self.assertEqual(x.begin('C'),v)
            x.finish(409)
            self.assertEqual(x.begin('G'),w)

    def test_incomplete_turn(self):
        x=model().start('guard')
        with self.assertRaises(ValueError):
            x.finish(200)
        x.begin('H')
        with self.assertRaises(ValueError):
            x.begin('C')
        with self.assertRaises(ValueError):
            x.finish(True)
        x.finish(None)
        self.assertEqual(x.begin('H'),16)

    def test_no_followup_without_confirmation(self):
        for k in (200,None):
            x=model().start('guard')
            x.begin('H')
            x.finish(None)
            self.assertEqual(x.begin('C'),3)
            x.finish(k)
            self.assertEqual(x.begin('G'),1)
