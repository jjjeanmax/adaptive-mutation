import unittest

from phase_registration_guard import RegistrationPrefix, RegistrationGuard, _Compatible
from phase_guarded_copy import combine
from phase_request_arrival import Call, Result
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import COUNT, OPEN, UNKNOWN, FORWARD, CATALOG
from phase_request_two_lines import SCALE, ALL


class TestRegistrationGuard(unittest.TestCase):
    def setUp(self):
        self.prefix = RegistrationPrefix()
        self.reg = Call('r1','a','POST',0,OPEN)
        self.read = Call('r2','a','GET',1,CATALOG)

    def test_only_earlier_same_key_same_tick(self):
        f = self.prefix.before_read
        self.assertFalse(f(1,self.read))
        self.assertFalse(f(1,self.reg))
        self.assertFalse(f(1,self.read._replace(before='b',token='r3')))
        self.assertTrue(f(1,self.read._replace(token='r4')))
        self.assertTrue(f(1,self.read._replace(token='r5',kind=UNKNOWN)))
        self.assertFalse(f(2,self.read._replace(token='r6')))

    def test_two_registrations_do_not_displace_one_another(self):
        f = self.prefix.before_read
        f(0,self.reg)
        f(0,self.reg._replace(token='r0',before='b',kind=UNKNOWN))
        self.assertTrue(f(0,self.read))
        self.assertTrue(f(0,self.read._replace(token='r3',before='b')))

    def test_known_other_post_does_not_enable_veto(self):
        self.prefix.before_read(0,self.reg._replace(kind=FORWARD))
        self.assertFalse(self.prefix.before_read(0,self.read))

    def test_faulty_input(self):
        self.prefix.before_read(5,self.reg)
        for t,q in ((4,self.read),(5.,self.read),(5,None),(5,self.read._replace(kind=True)),
                    (6,self.read._replace(method='OTHER')),(6,self.read._replace(service=-1)),
                    (6,self.read._replace(kind=COUNT)),(6,self.read._replace(before=''))):
            with self.assertRaises(ValueError):
                self.prefix.before_read(t,q)

    def test_result_is_irrelevant_on_same_tick(self):
        for status,after in [(None,'a'),(200,'a'),(200,'b'),(403,'a')]:
            m = _Compatible()
            m.predict(1,self.reg,2)
            m.close(Result('r1',after,status,False))
            self.assertEqual(m.predict(1,self.read,2),3)

    def test_stream_failure_stays_unknown(self):
        tree = dict(phase=[[-1,0,SCALE,0,0,0,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        m = RegistrationGuard(CompletionModel(tree),{})
        m.begin(1,self.reg)
        self.assertEqual(m.begin(1,self.read),ALL)
        self.assertTrue(m.broken)
        self.assertEqual(m.begin(2,self.read),ALL)

    def test_no_new_exclusions_for_any_two_masks(self):
        for x in range(1,64):
            for y in range(1,64):
                for poll in (True,False):
                    old = combine(x,y,poll)
                    updated = combine(x,y,True)
                    self.assertEqual(old & updated,old)
                    self.assertEqual(combine(x,old,True),updated)
                    if old != updated:
                        self.assertTrue(updated & 1)
                        self.assertGreater(updated.bit_count(),1)
