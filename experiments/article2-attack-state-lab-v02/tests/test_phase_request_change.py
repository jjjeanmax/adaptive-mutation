import itertools
import unittest

from phase_request_change import ALL, ChangeObserver, Cut, Estimate, Link, infer


def brute(values, errors):
    labels = [1 << i for i in range(6)]
    def fits(truth):
        return sum(not (value & bit) for value, bit in zip(values, truth, strict=True)) <= errors
    if any(fits([q]*len(values)) for q in labels):
        return None
    directions = set()
    indices = []
    for a, b in itertools.permutations(labels, 2):
        for i in range(1, len(values)):
            if fits([a]*i+[b]*(len(values)-i)):
                directions.add((a, b))
                indices.append(i)
    if len(directions) != 1:
        return None
    return Cut(*directions.pop(), min(indices)-1, max(indices))


def step(m, at, mask, name='a', after='a'):
    names = ((str(at), name),)
    answer, = m.begin(at, names, bytes([mask]), complete=True)
    if not m.close((Link(str(at), after),), verified=True):
        raise AssertionError('close failed')
    return answer


class ChangeTests(unittest.TestCase):
    def test_complete_small_alphabet_including_full_uncertainty(self):
        for n in range(1, 7):
            for values in itertools.product((1, 2, 3, ALL), repeat=n):
                for b in (0, 1):
                    self.assertEqual(infer(values)[2+b], brute(values, b), (values, b))
        for values in itertools.product((4, 8, 16, 32, 12, 48, 63), repeat=4):
            self.assertEqual(infer(values)[3], brute(values, 1))

    def test_constant_impossible_does_not_imply_unique_switch(self):
        self.assertIsNone(infer((1, 1, 6, 6))[2])
        self.assertIsNone(infer((1, 2, 4, 8))[3])
        self.assertIsNone(infer((1, 2, 1))[3])
        for bad in ((), (0,), (True,), (64,), (1,)*7):
            with self.assertRaises(ValueError):
                infer(bad)

    def test_rotated_line_and_bounds_and_no_self_confirmation(self):
        m = ChangeObserver()
        step(m, 1, 1)
        step(m, 2, 1, after='b')
        step(m, 3, 32, 'b', 'b')
        first = step(m, 4, 32, 'b', 'b').signals[-1]
        self.assertEqual(first, (1, 1, 4, 1, 32, True))
        second = step(m, 5, 33, 'b', 'b')
        self.assertFalse(second.signals[-1].fresh)
        self.assertEqual((second.raw, second.phases), (33, 32))
        self.assertEqual(m.state['b'][0][-1], (5, 33))
        bad, = m.begin(6, (('x', 'a'),), bytes([1]), complete=True)
        self.assertEqual(bad, Estimate())
        self.assertFalse(m.valid)

    def test_conflict_does_not_overwrite_current(self):
        m = ChangeObserver()
        for i, mask in enumerate((1, 1, 1, 2, 2, 4)):
            actual = step(m, i, mask)
        self.assertTrue(actual.conflict)
        self.assertEqual(actual.phases, 4)

    def test_others_and_simultaneous_rows(self):
        for reverse in (False, True):
            m = ChangeObserver()
            step(m, 0, 2)
            step(m, 1, 2)
            step(m, 2, 8, 'b', 'b')
            plan = [('x','a',8,'c'), ('y','c',16,'c'), ('z','b',8,'b')]
            if reverse:
                plan.reverse()
            out = m.begin(3, tuple(x[:2] for x in plan), bytes(x[2] for x in plan),
                          complete=True)
            self.assertFalse(any(x.signals[-1] for x in out))
            self.assertTrue(m.close(tuple(Link(r,k) for r,_,_,k in plan), verified=True))
            self.assertEqual(m.state['c'][0], ((0,2),(1,2),(3,24)))
            self.assertEqual(m.state['b'][0], ((2,8),(3,8)))

    def test_time_and_invalid_closures_stop_only_current_instance(self):
        for links in ((Link('r','b'), Link('s','a')), (Link('r','c'), Link('s','c')),
                      (Link('r','c'), Link('r','d')), (Link('r','c'),)):
            m = ChangeObserver()
            m.begin(1, (('r','a'), ('s','b')), b'\1\1', complete=True)
            self.assertFalse(m.close(links, verified=True))
            self.assertEqual(m.begin(2, (('x','a'),), b'\1', complete=True), (Estimate(),))
        for tick, complete, rid, b in ((2, True, 'new', 1), (3, True, '2', 1),
                                       (3, False, 'new', 1), (3, True, 'new', 0)):
            m = ChangeObserver()
            step(m, 2, 1)
            self.assertEqual(m.begin(tick, ((rid,'a'),), bytes([b]), complete=complete),
                             (Estimate(),))
            self.assertFalse(m.valid)
