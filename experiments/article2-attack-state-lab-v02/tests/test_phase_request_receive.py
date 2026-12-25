import unittest
from unittest.mock import patch
from phase_request_ready import PreparedObserver, Query
from phase_request_observer import Completion
from phase_request_receive import Receipt, ALL, LIMIT


def setup():
    tables = [{(0,):(0,15,0,0,0,0)}]+[{} for _ in range(5)]
    o = PreparedObserver((tables,540000),{})
    x = Query('0','s',0,'GET')
    o.decide(0,x,x,version=o.version,live=True)
    assert o.finish(0,((Completion(x,'s',200),None),),complete=True)
    q = Query('1','s',1,'GET')
    return o,q,Receipt(o,o.version,1,q,Query(*q),5,live=True)


@patch('phase_request_receive.perf_counter_ns',return_value=9)
class Receiver(unittest.TestCase):
    def test_once(self,clock):
        o,q,r = setup()
        self.assertEqual(r.take(o,Query(*q),5,live=True),2)
        self.assertEqual(r.take(o,q,5,live=True),ALL)

    def test_wrong_binding_retires_receipt(self,clock):
        for other in (0,1,2,3,4):
            o,q,r = setup()
            key = q._replace(before='x') if other==0 else q
            actual = setup()[0] if other==1 else o
            start = 6 if other==2 else 5
            if other==3:
                r.close()
            self.assertEqual(r.take(actual,key,start,live=other!=4),ALL)
            self.assertEqual(r.take(o,q,5,live=True),ALL)

    def test_no_read_after_commit(self,clock):
        o,q,r = setup()
        self.assertTrue(o.finish(1,((Completion(q,'s',200),None),),complete=True))
        self.assertEqual(r.take(o,q,5,live=True),ALL)

    def test_strict_at_start_and_completion(self,clock):
        for times in ((8,7),(9,LIMIT+5),(10,11,LIMIT+5),(4,7)):
            clock.side_effect = times
            o,q,r = setup()
            self.assertEqual(r.take(o,q,5,live=True),ALL)

    def test_cannot_reissue_pending(self,clock):
        o,q,r = setup()
        duplicate = Receipt(o,o.version,1,q,q,5,live=True)
        self.assertEqual(duplicate.take(o,q,5,live=True),ALL)
        self.assertEqual(r.take(o,q,5,live=True),2)
