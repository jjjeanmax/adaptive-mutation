from itertools import permutations
import unittest

from phase_request_demand_assignment import Book, Check, Demand, Request, compare


SCOPE = ('s', 't', 'a', 'o', 'v', 'r')
A, B, C = tuple(Request(SCOPE, 1, i, str(i), i, i*10, i*10+1) for i in (1, 2, 3))


def batch(*slots):
    return Book(SCOPE, 1, 5, 50, True,
                tuple(Demand(chr(97+i), p, 2, 45) for i, p in enumerate(slots)))


def apply(book, past=(A, B), now=C, mask=16):
    return compare(book, SCOPE, 1, past, now, 32, mask)


class TestAssignment(unittest.TestCase):
    def test_all_incidence_matrices(self):
        for bits in range(512):
            choices = tuple(tuple(i+1 for i in range(3) if bits & 1 << (3*j+i))
                            for j in range(3))
            prefix = [(a, b, c) for a, b, c in permutations(range(3))
                      if 1 in choices[a] and 2 in choices[b]]
            allowed = tuple(sorted(set('abc'[c] for a, b, c in prefix if 3 in choices[c])))
            expected = ('compatible' if allowed else 'unmatched' if prefix else 'unknown')
            self.assertEqual(apply(batch(*choices)),
                             Check(expected, allowed, 17 if allowed else 16), bits)

    def test_augment_and_reorder(self):
        for slots in (((1, 2), (2, 3), (1,)), ((1,), (2, 3), (1, 2))):
            self.assertEqual(apply(batch(*slots)), Check('compatible', ('b',), 17))

    def test_conflict_despite_elementwise_coverage(self):
        self.assertEqual(apply(batch((1, 3), (2,), (2,))), Check('unmatched', (), 16))

    def test_repeat_for_distinct_demands(self):
        self.assertEqual(apply(batch((1,), (1,), (1,)), (A, B._replace(part=1)),
                               C._replace(part=1)), Check('compatible', ('a', 'b', 'c'), 17))

    def test_no_loss_of_existing_phases(self):
        for mask in range(1, 64):
            self.assertEqual(apply(batch((1,), (2,), (3,)), mask=mask).mask, mask | 1)

    def test_source_defects(self):
        book = batch((1,), (2,), (3,))
        for item in (None, book._replace(complete=False), book._replace(revision=2),
                     book._replace(received=10), book._replace(expires=32),
                     book._replace(demands=book.demands*2),
                     book._replace(demands=(book.demands[0]._replace(registered=6),)),
                     book._replace(demands=(book.demands[0]._replace(expires=32),)),
                     batch((True,)), batch((1, 1)), batch(*((1,),)*49)):
            self.assertEqual(apply(item), Check('unknown', (), 16))

    def test_chain_defects(self):
        book = batch((1,), (2,), (3,))
        for attrs in (dict(at=21), dict(received=33), dict(revision=2), dict(token='2'),
                      dict(scope=SCOPE[:-1]+('x',)), dict(part=0), dict(number=4)):
            self.assertEqual(apply(book, now=C._replace(**attrs)).status, 'unknown')
        for past in ((A,), (B, A), (A, B._replace(received=31)), (A, A)):
            self.assertEqual(apply(book, past=past).status, 'unknown')

    def test_invalid_prior_mask(self):
        for mask in (None, 0, True, 64):
            self.assertEqual(apply(None, mask=mask), Check('unknown', (), 63))
