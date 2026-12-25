import unittest

from phase_request_at_service import (AtService, Intake, Query, Link, encode, decode,
                                      acknowledge, MAX)
from test_phase_request_recurrence import fitted


def call(n=1,k='a'):
    return Intake(Query(f'{n:032x}',k*32,0,'GET'),1)


def end(gen,n=1,k='b'):
    return acknowledge(gen,(Link(f'{n:032x}',k*32),))


class TestAtService(unittest.TestCase):
    def test_round_trip(self):
        calls = (call(),Intake(Query('3'*32,'e'*32,MAX,'POST'),MAX))
        self.assertEqual(decode(encode(calls)),calls)

    def test_no_truncation_or_invalid_method(self):
        for k in ('', 'g', 'aa'):
            with self.assertRaises(ValueError):
                encode((call(k=k),))
        raw = encode((call(),))
        for x in (b'',raw[:-1],raw[:-1]+bytes([2]),raw+bytes([0])):
            with self.assertRaises(ValueError):
                decode(x)

    def test_other_group_and_other_call(self):
        for reply in (end(3),end(4,2),b'',end(4)*2):
            s = AtService(fitted())
            s.begin(4,0,(call(),))
            with self.assertRaises(ValueError):
                s.finish(reply)
            self.assertFalse(s.valid)
            with self.assertRaises(ValueError):
                s.finish(end(4))

    def test_lost_completion_no_carry_over(self):
        s = AtService(fitted())
        s.begin(4,0,(call(),))
        with self.assertRaises(ValueError):
            s.begin(5,1,(call(2),))
        self.assertFalse(s.valid)

    def test_rotation_and_generation(self):
        s = AtService(fitted())
        s.begin(4,0,(call(),))
        s.finish(end(4))
        s.begin(6,1,(call(2,'b'),))
        s.finish(end(6,2,'c'))
        with self.assertRaises(ValueError):
            s.begin(6,2,(call(3,'c'),))

    def test_duplicate_identity(self):
        s = AtService(fitted())
        with self.assertRaises(ValueError):
            s.begin(4,0,(call(),call()))
        self.assertFalse(s.valid)
