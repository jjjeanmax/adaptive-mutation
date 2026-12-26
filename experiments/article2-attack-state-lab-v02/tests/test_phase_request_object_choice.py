"""Passive two-class choice on synthetic classes. No service is contacted."""
import unittest
from itertools import product

from phase_request_frontier import Frontier, Rule, UNKNOWN
from phase_request_object_choice import Answer, select, resolve
from phase_request_reconciled_hint import ALL, ConflictHistory, Hint
from phase_request_series import Link


def lookup(masks, keys=(4, 8), prior=None, bit=None):
    row = {obj: (Rule(mask, mask, ()), UNKNOWN)
           for obj, mask in zip((*keys, None), masks, strict=True)}
    table = Frontier(5, UNKNOWN, (), {None: ((), row)})
    guard = ConflictHistory()
    if prior:
        guard.begin((('a','s'),), bytes([prior]))
        guard.close((Link('a','s'),), verified=True)
    return select(table, guard, ('x','y',1), 10, Hint('b','s','GET',7,bit))


class ScopedChoice(unittest.TestCase):
    def test_exact_direction_and_abstention(self):
        for masks in product((1,2,4,8,16,32,63),repeat=3):
            choice = lookup(masks)
            self.assertEqual(choice, lookup(masks, bit=True))
            self.assertEqual(choice, lookup(masks, bit=False))
            self.assertEqual(choice.fallback, masks[0] | masks[1] | masks[2])
            self.assertEqual(choice.count, len(set(masks)))
            if choice.count != 2:
                self.assertIsNone(choice.question)
                continue
            self.assertTrue(choice.question.members)
            for obj, answer in zip((4, 8, 77), masks):
                bit = obj in choice.question.members
                self.assertEqual(resolve(choice, Answer(choice.question, bit, 12), 14), answer)

    def test_failed_scope_and_deadlines(self):
        c = lookup((8, 1, 1))
        q = c.question
        a = Answer(q, True, 13)
        self.assertEqual(resolve(c, a, 16, uncertainty=1), 8)
        bad = [None, a._replace(included=1), a._replace(received=12), a._replace(received=14)]
        for field, value in (('scope', ('x','z',1)), ('scope', ('x','y',True)),
                             ('members',frozenset({8})), ('tick',11)):
            bad.append(a._replace(question=q._replace(**{field:value})))
        for field,value in (('request','c'), ('before','x'), ('method','POST'), ('service',9)):
            bad.append(a._replace(question=q._replace(hint=q.hint._replace(**{field:value}))))
        for value in bad:
            self.assertEqual(resolve(c, value, 16, uncertainty=1), 9)

    def test_collision_and_relabelling(self):
        a = lookup((8, 32, 8))
        b = lookup((8, 32, 8), keys=(300, 2))
        self.assertEqual((a.fallback, a.yes, a.no), (b.fallback, b.yes, b.no))
        self.assertEqual((a.question.members,b.question.members), ({8},{2}))
        self.assertEqual(lookup((1, 8, 32)).count, 3)
        self.assertEqual(lookup((1, 1, 1), prior=8).fallback, ALL)
