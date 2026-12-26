import unittest

from phase_request_pending_codes import PendingCodes
from phase_request_status_pair import Completed


SCOPE = ('session','job',1)


def record(k,after,rid='r',at=1):
    return Completed(SCOPE,rid,k,after,200,at)


class Pending(unittest.TestCase):
    def test_only_the_same_line_releases(self):
        q = PendingCodes(SCOPE)
        v = record('a','c')
        w = record('b','b','s')
        self.assertEqual(q.begin(1,('a','b')),())
        self.assertTrue(q.finish((v,w),verified=True))
        self.assertEqual(q.begin(2,('b',)),(w,))
        self.assertTrue(q.finish((record('b','b','t',2),),verified=True))
        self.assertEqual(q.begin(3,('c','c')),(v,))

    def test_chain(self):
        q = PendingCodes(SCOPE)
        v,w = record('a','b'),record('b','c','s')
        q.begin(1,('b','a'))
        self.assertTrue(q.finish((w,v),verified=True))
        self.assertEqual(q.begin(2,('c',)),(v,w))

    def test_cycle_and_reuse(self):
        for target in ('a','b'):
            q = PendingCodes(SCOPE)
            q.begin(1,('a','b'))
            second = record('b',target,'s' if target=='a' else 'r')
            self.assertFalse(q.finish((record('a','b'),second),verified=True))
            self.assertFalse(q.valid)
            self.assertIsNone(q.begin(2,('b',)))

    def test_wrong_version_expired_or_missing(self):
        for v in (record('a','a',at=0),record('a','a')._replace(scope=('session','job',2)),None):
            q = PendingCodes(SCOPE)
            q.begin(1,('a',))
            self.assertIsNone(q.finish((v,),verified=True))
        q = PendingCodes(SCOPE)
        q.begin(1,('a',))
        self.assertTrue(q.finish((record('a','b'),),verified=True))
        self.assertIsNone(q.begin(2,('a',)))
