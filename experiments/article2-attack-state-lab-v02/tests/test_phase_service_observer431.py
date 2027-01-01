import unittest
from unittest.mock import patch

from phase_service_observer431 import Observer


class Cursor:
    def __init__(self,*args):
        self.result = 1

    def issue(self,rank,method,op):
        return self.result

    def finish(self,code):
        self.result = 2 if code==200 else 4


class TestObserver(unittest.TestCase):
    def setUp(self):
        mocked = patch('phase_service_observer431.Stream',Cursor)
        mocked.start()
        self.addCleanup(mocked.stop)
        self.r = Observer(None,None)
        self.a,self.b = (1,1),(2,1)
        self.r.begin(self.a)
        self.r.begin(self.b)

    def test_only_prior_response(self):
        self.assertEqual(self.r.issue(self.a,0,'G'),1)
        self.r.finish(self.a,0,200)
        self.assertEqual(self.r.snapshot(),((self.a,0,1),))
        self.assertEqual(self.r.issue(self.a,1,'G'),2)
        self.assertEqual(self.r.issue(self.b,0,'G'),1)

    def test_unrelated_call_remains_live(self):
        self.r.issue(self.a,0,'G')
        self.r.issue(self.b,0,'G')
        self.assertFalse(self.r.retire(self.a,drained=True))
        self.r.finish(self.a,0,200)
        self.assertFalse(self.r.retire(self.a,drained=1))
        self.assertTrue(self.r.retire(self.a,drained=True))
        self.assertEqual(self.r.snapshot(),((self.b,0,1),))
        self.r.finish(self.b,0,404)
        self.assertEqual(self.r.issue(self.b,1,'R'),4)

    def test_stale_proof_and_reuse(self):
        self.r.issue(self.a,0,'G')
        self.r.finish(self.a,0,None)
        fresh = (1,2)
        self.r.begin(fresh)
        self.assertFalse(self.r.snapshot())
        self.r.issue(fresh,0,'G')
        self.r.finish(fresh,0,200)
        self.assertFalse(self.r.retire(self.a,drained=True))
        self.assertEqual(self.r.snapshot(),((fresh,0,1),))
        self.assertTrue(self.r.retire(fresh,drained=True))
        with self.assertRaises(ValueError):
            self.r.begin(fresh)

    def test_drain_without_calls(self):
        self.assertFalse(self.r.retire(self.b,drained=False))
        self.assertTrue(self.r.retire(self.b,drained=True))
        self.assertFalse(self.r.retire(self.b,drained=True))
        with self.assertRaises(ValueError):
            self.r.issue(self.b,0,'R')

    def test_out_of_order(self):
        with self.assertRaises(ValueError):
            self.r.issue(self.a,1,'G')
        self.r.issue(self.a,0,'G')
        with self.assertRaises(ValueError):
            self.r.issue(self.a,0,'G')
        with self.assertRaises(ValueError):
            self.r.begin((1,2))
        with self.assertRaises(ValueError):
            self.r.finish(self.b,0,200)
        with self.assertRaises(ValueError):
            self.r.finish(self.a,0,True)
        self.r.finish(self.a,0,200)
        with self.assertRaises(ValueError):
            self.r.finish(self.a,0,200)


if __name__ == '__main__':
    unittest.main()
