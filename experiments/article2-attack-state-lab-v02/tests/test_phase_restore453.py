from itertools import product
from unittest import TestCase

from phase_continuation451 import MASKS, Rule
from phase_explicit_gap447 import ReturnVotes
from phase_stream453 import Stream
from phase_restore453 import Restore


def model():
    return Rule(ReturnVotes([((('C',401),('C',401)),'O',2)],
                            lambda h,op:(1,)*4))


def register(stream,t,op='D',code=200):
    value = stream.issue(t,op)
    if not stream.observe(t+1,code):
        raise AssertionError('missing registration')
    return value


class Tests(TestCase):
    def test_loss_certificate_required(self):
        for option in (False,True):
            s = Restore(model(),recover=option)
            register(s,0)
            self.assertEqual(register(s,3) if option else s.issue(3,'D'),
                             (63,63) if not option else (1,1))
            self.assertEqual(s.size,2 if option else 0)

    def test_cap_response_and_reset(self):
        s = Restore(model(),recover=True,limit=1)
        register(s,0)
        self.assertEqual(s.issue(3,'O'),(63,63))
        self.assertEqual(s.overflow,1)
        self.assertFalse(s.finish(4,1,200))
        with self.assertRaises(ValueError):
            s.reset(5,confirmed_idle=False)
        self.assertEqual(s.issue(5,'O'),(63,63))
        s.reset(6,confirmed_idle=True)
        self.assertTrue(s.idle)
        register(s,6)
        self.assertFalse(s.finish(8,0,401))
        self.assertFalse(s.idle)

    def test_missing_header_and_registration_never_reconstructed(self):
        for serial in (True,1,2,3,150):
            s = Restore(model(),recover=True)
            self.assertEqual(s.issue(serial,'D'),(63,63))
            self.assertFalse(s.size)
        s = Restore(model(),recover=True)
        s.issue(0,'O')
        self.assertFalse(s.observe(2,401))

    def test_brute_all_short_continuations(self):
        rule = model()
        ix = MASKS.index('joint')
        cases = tuple(product('CO',(200,401)))
        callbacks = tuple(product((0,1),(200,401)))
        checked = 0
        for calls in product(cases,repeat=2):
            for bits in ((1,0),(0,1),(1,1)):
                for visible in (callbacks if sum(bits)==1 else [None]):
                    s = Restore(rule,recover=True)
                    for i,(op,code) in enumerate(calls):
                        register(s,2*i,op,code)
                    if visible is not None:
                        s.finish(4+bits.index(0),*visible)
                    actual = s.issue(6,'O')
                    expected = [0,0]
                    for flow in product(callbacks,repeat=2):
                        if visible and flow[bits.index(0)]!=visible:
                            continue
                        ref = Stream(rule,collapse=True)
                        for i,(op,code) in enumerate(calls):
                            register(ref,2*i,op,code)
                        for i,r in enumerate(flow):
                            ref.finish(4+i,*r)
                        if ref.valid:
                            out = ref.issue(6,'O')
                            for j in (0,1):
                                expected[j] |= out[j][ix]
                    self.assertEqual(actual,tuple(expected) if any(expected) else (63,63))
                    checked += 1
        self.assertEqual(checked,144)
