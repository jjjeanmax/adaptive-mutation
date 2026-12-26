"""Only earlier, unambiguously visible cross-service reads may refine a set."""
import unittest
from phase_request_crossing import Forecast,History,Previous,narrow,interval
from phase_request_series import Intake,Link,Query


def call(req,s,key='k',verb='GET'):
    return Intake(Query(req,key,0,verb),s)


class Crossing(unittest.TestCase):
    def test_strict_gap(self):
        for delta in (0,-1,None,11):
            self.assertEqual(narrow(63,delta,10).chosen,63)
        self.assertEqual(narrow(63,10,10),Forecast(63,2,2))
        self.assertEqual(narrow(63,None,10),Forecast())
        self.assertEqual(narrow(63,1,0),Forecast(63,2,63))

    def test_no_override_of_disagreeing_or_singleton(self):
        for mask in range(1,64):
            row = narrow(mask,9,10)
            self.assertEqual(mask&row.chosen,row.chosen)
            if not (mask&2) or mask.bit_count()==1:
                self.assertEqual(row,Forecast(mask,mask,mask))

    def test_rotation_and_missing(self):
        h = History()
        h.advance({'r':call('r',3)},(Link('r','new'),),20)
        self.assertIsNone(h.gap(call('a',1),30))
        self.assertEqual(h.gap(call('a',1,'new'),30),10)
        self.assertIsNone(h.gap(call('a',1,'new','POST'),30))
        h.advance({'a':call('a',None,'new')},(Link('a','new'),),30)
        self.assertIsNone(h.gap(call('b',1,'new'),40))

    def test_all_orderings_must_support_change(self):
        h = History()
        h.advance({'a':call('a',3),'b':call('b',4)},(Link('a','k'),Link('b','k')),10)
        self.assertIsNone(h.gap(call('c',3),21))
        self.assertIsNone(h.gap(call('c',4),21))
        self.assertEqual(h.gap(call('c',5),21),11)
        self.assertIsNone(h.gap(call('c',5),10))
        self.assertEqual(interval((Previous(1,11),Previous(2,9)),4,16),7)

    def test_same_time_chain_and_write_break(self):
        h = History()
        h.advance({'a':call('a',3),'b':call('b',4,'s','POST')},
                  (Link('b','last'),Link('a','s')),10)
        self.assertIsNone(h.gap(call('z',5,'last'),12))
        self.assertEqual(set(h.last),{'last'})


if __name__ == '__main__':
    unittest.main()
