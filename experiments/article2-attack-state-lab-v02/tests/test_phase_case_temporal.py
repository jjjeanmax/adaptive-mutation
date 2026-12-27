"""Independent finite oracle for time windows and single record errors (plan 251)."""
from fractions import Fraction
from itertools import permutations, product
import unittest

from phase_case_resolution import EMPTY, ResolvedHistory
from phase_case_temporal import TemporalHistory, Window


def orders(groups):
    # All distinguishable binary histories with the original timestamp order.
    # Within each tie the multiplicity of each distinct bit order is constant.
    choices = [set(permutations(group)) for group in groups]
    for parts in product(*choices):
        yield sum(parts, ())


def edited(seq):
    # Edit the *entire* history before slicing. Removing the last included
    # item may introduce an item previously outside the window.
    for i in range(len(seq)):
        yield seq[:i] + (not seq[i],) + seq[i+1:]
        yield seq[:i] + seq[i+1:]
    for i in range(len(seq)+1):
        for value in (False, True):
            yield seq[:i] + (value,) + seq[i:]


def oracle(groups, first, size):
    def window(seq):
        return seq[:size] if first else seq[-size:]

    def answer(bits):
        if not bits:
            return 3
        rate = Fraction(sum(bits), len(bits))
        return 2 if rate >= Fraction(19,20) else 1 if rate <= Fraction(1,20) else 3

    rates = []
    plain = stable = 0
    for seq in orders(groups):
        bits = window(seq)
        rates.append(Fraction(sum(bits),len(bits)) if bits else Fraction(1,2))
        plain |= answer(bits)
        for other in edited(seq):
            stable |= answer(window(other))
    return sum(rates)/len(rates), plain, stable | plain


def normalized(v):
    return Fraction(v.hits,v.total), v.plain, v.stable


class WindowTests(unittest.TestCase):
    def compare(self, groups, size=20):
        for first in (False,True):
            expected = oracle(groups,first,size)
            for reverse in (False,True):
                w = Window(first=first,size=size)
                for at,group in enumerate(groups):
                    for value in (reversed(group) if reverse else group):
                        w.add(at,value)
                self.assertEqual(normalized(w.vote()),expected,(first,size,groups))
                self.assertEqual(normalized(w.vote()),expected)

    def test_short_tied_windows_all_binary_histories(self):
        for bits in product((False,True),repeat=5):
            for size in (1,3,4):
                self.compare([bits[:2],bits[2:3],bits[3:]],size)

    def test_boundaries_and_continued_updates(self):
        for positive in (False,True):
            single = [(positive,)]
            for length in (0,1,18,19,20,21,22,25):
                self.compare(single*length)
            tie = (positive,positive,not positive)
            for length in (17,18,19,20,21):
                self.compare([tie]+single*length+[(not positive,positive)])
                self.compare(single*length+[tie]+[(not positive,)])
            self.compare([tie]+single*42+[tie])

    def test_tied_mean_and_extreme_verdict_differ(self):
        # 18 positives then two of [4 positive, 2 negative], first or last.
        # The mean score is 29/30. Some orders reach just 18/20.
        w = Window()
        for i in range(18):
            w.add(i, True)
        for x in (True,False,False):
            w.add(18,x)
        # Default window drops the first positive. Reverse the clock layout
        # below to put the tie on the cut in the default window.
        self.assertEqual(normalized(w.vote()), (Fraction(9,10),3,3))
        for first in (False,True):
            groups = [(True,)]*18+[(True,True,True,True,False,False)]
            if not first:
                groups.reverse()
            w = Window(first=first)
            for at,group in enumerate(groups):
                for value in group:
                    w.add(at,value)
            self.assertEqual(normalized(w.vote()), (Fraction(29,30),3,3))

    def test_reject_invalid_or_reversed_receipt(self):
        for kwargs in (dict(size=True),dict(size=0),dict(size=2.0),dict(first=1)):
            with self.assertRaises(ValueError):
                Window(**kwargs)
        w = Window()
        self.assertEqual(w.vote(), EMPTY)
        for at,grade in ((True,True),(-1,True),(1.5,False),(1,1),(1,None)):
            with self.assertRaises(ValueError):
                w.add(at,grade)
        w.add(2,True)
        with self.assertRaises(ValueError):
            w.add(1,False)
        w.add(2,False)
        self.assertEqual(normalized(w.vote()), (Fraction(1,2),3,3))


class TemporalTests(unittest.TestCase):
    def test_control_and_reversed_local_trends(self):
        history, control = TemporalHistory(), ResolvedHistory()
        for at in range(40):
            for org,sig,value in ((0,('x',),at>=20),(1,('x',),False),(0,('y',),True)):
                history.receive(at,org,sig,value)
                control.receive(at,org,sig,(),value)
            current = history.observe(at+1,0,('x',),complete=True)
            local = control.observe(at+1,0,('x',),(),complete=True)[1]
            self.assertEqual(normalized(current[0]),normalized(local))
        self.assertEqual(tuple(map(normalized,current)),
                         ((Fraction(1,2),3,3),(0,1,1),(1,2,2)))
        self.assertEqual(tuple(map(normalized,history.observe(40,2,('x',),complete=True))),
                         ((Fraction(1,4),3,3),)*3)
        self.assertEqual(history.observe(40,0,('new',),complete=True),(EMPTY,)*3)
        self.assertEqual(history.observe(40,0,('x',),complete=False),(EMPTY,)*3)

    def test_observe_then_receive_at_same_time(self):
        h = TemporalHistory()
        self.assertEqual(h.observe(0,0,('a',),complete=True),(EMPTY,)*3)
        self.assertEqual(h.observe(0,0,('b',),complete=True),(EMPTY,)*3)
        h.receive(0,0,('a',),True)
        h.receive(0,0,('a',),True)
        with self.assertRaises(ValueError):
            h.observe(0,1,('b',),complete=True)
        self.assertEqual(tuple(map(normalized,h.observe(2,0,('a',),complete=True))),
                         ((1,2,3),)*3)
        with self.assertRaises(ValueError):
            h.receive(1,1,('b',),True)
        with self.assertRaises(ValueError):
            h.observe(1,0,('a',),complete=True)
        h.receive(2,0,('a',),False)
        self.assertEqual(tuple(map(normalized,h.observe(3,0,('a',),complete=True))),
                         ((Fraction(2,3),3,3),)*3)

    def test_invalid_key_or_label(self):
        h = TemporalHistory()
        for at,org,key in ((True,0,('a',)),(0,False,('a',)),(0,-1,('a',)),(0,1,())):
            with self.assertRaises(ValueError):
                h.receive(at,org,key,True)
            with self.assertRaises(ValueError):
                h.observe(at,org,key,complete=True)
        with self.assertRaises(ValueError):
            h.receive(0,0,('a',),1)


if __name__ == '__main__':
    unittest.main()
