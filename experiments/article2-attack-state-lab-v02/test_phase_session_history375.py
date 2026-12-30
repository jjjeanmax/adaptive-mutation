"""Synthetic guard tests for 375. No empirical session labels."""
from itertools import permutations
import unittest

from phase_session_history375 import SessionHistory

D=("browser-os","B","false")
T=("mobile-os","C","true")
Z=("","","")


def login(s="1",device=D):
    return "a",s,"log_in",False,device


class HistoryTests(unittest.TestCase):
    def test_partial_context(self):
        h=SessionHistory()
        h.ingest(1,[login()])
        h.ingest(2,[login("2",T)])
        self.assertEqual(h.predict(3,"a",D),("2","2",None,"1",2))
        self.assertIsNone(h.predict(3,"a",Z).compatible)
        self.assertIsNone(h.predict(3,"a",D,True).compatible)
        self.assertEqual(h.predict(3,"b",T).candidates,0)
        self.assertEqual(h.restrict(3,"a",D,{("1",1):1,("2",2):4}),5)
        self.assertEqual(h.restrict(3,"a",D,{("1",1):1}),63)
        self.assertEqual(h.restrict(3,"a",D,{("1",1):True,("2",2):4}),63)

    def test_closure(self):
        h=SessionHistory()
        h.ingest(1,[login()])
        h.ingest(2,[("a","1","close_session",True,D)])
        self.assertEqual(h.predict(3,"a",D).unique_open,"1")
        h.ingest(3,[("a","1","log_out",False,D)])
        self.assertEqual(h.predict(4,"a",D),("1",None,None,None,0))
        h.ingest(4,[login()])
        self.assertEqual(h.restrict(5,"a",T,{("1",1):1}),63)
        self.assertEqual(h.restrict(5,"a",T,{("1",4):1}),1)

    def test_equal_times(self):
        for rows in permutations([login(),login("2"),("a","1","log_out",False,D)]):
            h=SessionHistory()
            h.ingest(1,rows)
            self.assertEqual(h.predict(2,"a",D),(None,None,None,None,2))
            self.assertEqual(h.restrict(2,"a",D,{("1",1):1,("2",1):2}),63)
            with self.assertRaises(ValueError):
                h.ingest(1,[])
            with self.assertRaises(ValueError):
                h.predict(1,"a",D)

    def test_missing_fields_and_unknown(self):
        h=SessionHistory()
        h.ingest(5,[login("1",Z),login("2",T),login("")])
        self.assertIsNone(h.predict(6,"a",T).compatible)
        self.assertEqual(h.predict(6,"a",D).compatible,"1")
        h.ingest(6,[("a","2","flag_session_mismatch",False,T)])
        self.assertEqual(h.predict(7,"a",T).candidates,2)
