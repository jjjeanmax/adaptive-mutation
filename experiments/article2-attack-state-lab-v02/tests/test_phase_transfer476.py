import unittest

from phase_echo475 import Echo
from phase_transfer476 import Exceptions, Transfer


class Table:
    rows = [dict(G=(1,{200:0,409:1}),C=(2,{200:0,409:1})),
            dict(G=(2,{200:1,409:1}),C=(8,{200:0,409:1}))]


def fold():
    return [[('G',409,0),('G',200,0)],[('C',409,3),('G',200,1),('C',200,1)]]


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.fit = Exceptions([fold(),fold()])

    def test_conflicting_support(self):
        self.assertEqual(self.fit.after,{False:1,True:2})
        for row in [[],[[('G',409,0),('G',200,0)]],
                    fold()+[[('G',409,0),('C',200,1)]]]:
            x = Exceptions([fold(),row])
            self.assertLess(len(x.after),2)
        self.assertEqual(self.fit.following('C',3,'carry'),0)

    def test_delayed_effect(self):
        for mode,expected in [('carry',1),('output',2),('union',2)]:
            t = Transfer(Table(),self.fit,mode)
            mask,links = t[0]['G']
            self.assertEqual(mask,1)
            self.assertEqual(t[links[200]]['C'][0],2)
            mask,links = t[links[409]]['G']
            self.assertEqual(mask,3 if mode=='union' else 1)
            self.assertEqual(t[links[200]]['G'][0],expected)

    def test_unsupported_operation(self):
        t = Transfer(Table(),self.fit)
        self.assertEqual(t[t[0]['G'][1][409]]['C'][0],8)
        self.assertEqual(t[t[0]['C'][1][409]]['C'][0],2)

    def test_feasible_paths_and_line_swap(self):
        for i in (0,1):
            x = Echo(Transfer(Table(),self.fit),recover=True)
            x.notice(1,1,'C',409)
            x.notice(2,2,'G',409)
            self.assertEqual(x.receipt(3,i,3,409)[0],3)
            self.assertEqual(x.receipt(4,1-i,4,409)[0],3)
            x.notice(5,5,'G',200)
            self.assertEqual(x.receipt(6,i,2,200)[0],3)
            x.finish()

    def test_no_contradictory_hint(self):
        with self.assertRaises(ValueError):
            Transfer(Table(),self.fit,'bad')
        with self.assertRaises(ValueError):
            Exceptions([fold()])
        with self.assertRaises(ValueError):
            Exceptions([fold(),[[('G',200,6)]]])
