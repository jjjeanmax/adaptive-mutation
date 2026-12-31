from itertools import product
import unittest

from phase_roster411 import Answer, Applied, Notice, Pending, Scope, UNKNOWN

SCOPE = Scope(4, 17, 7, 11, 13, (21, 33))
PHASES = (1, 40)


def notice(rev, mask, s=SCOPE):
    return Notice(s, rev, frozenset(t for i, t in enumerate(s.jobs) if mask & (1 << i)))


def pending(*inputs, closed=True):
    p = Pending(SCOPE, PHASES, closed=closed)
    for record in inputs:
        p.observe(record)
    return p


class RosterTests(unittest.TestCase):
    def test_enumeration(self):
        for old, current, lose_old, lose_new, lose_stamp, reverse in product(
                (1, 2, 3), (1, 2, 3), *([(False, True)]*4)):
            events = [] if lose_old else [notice(3, old)]
            if not lose_new:
                events.append(notice(4, current))
            if reverse:
                events.reverse()
            p = pending(*events)
            out = p.receive(None if lose_stamp else Applied(SCOPE, 4, current.bit_count()))
            self.assertEqual(out.must & current, out.must)
            self.assertEqual(out.may & current, current)
            self.assertFalse(out.automatic_defender_action_authorized)
            self.assertEqual(out.exact, not lose_stamp and (not lose_new or current == 3))
            if out.exact:
                self.assertEqual(out.must, current)
                self.assertEqual(out.phases, (1 if current & 1 else 0, 40 if current & 2 else 0))

    def test_new_stamp_with_old_notice(self):
        p = pending(notice(1, 1))
        self.assertEqual(p.receive(Applied(SCOPE, 2, 1)), Answer(0, 3, PHASES, 1))

    def test_one_use(self):
        p = pending(notice(3, 3))
        stamp = Applied(SCOPE, 3, 2)
        self.assertEqual(p.receive(stamp).phases, PHASES)
        self.assertEqual(p.receive(stamp), UNKNOWN)
        self.assertFalse(p.observe(notice(4, 1)))

    def test_conflict_sticky(self):
        for clash in [notice(3, 2), Notice(SCOPE, 3, frozenset({21, 35}))]:
            p = pending(notice(3, 1), clash, notice(3, 1))
            self.assertEqual(p.receive(Applied(SCOPE, 3, 1)), UNKNOWN)
        self.assertEqual(pending(notice(3, 1)).receive(Applied(SCOPE, 3, 2)), UNKNOWN)

    def test_stale(self):
        self.assertEqual(pending(notice(4, 2)).receive(Applied(SCOPE, 3, 1)), UNKNOWN)
        # A common-mode lie about the revision cannot be detected locally.
        self.assertEqual(pending(notice(3, 1)).receive(Applied(SCOPE, 3, 1)).must, 1)

    def test_scope_and_type(self):
        for i, name in enumerate(SCOPE._fields):
            for bad in (True, 39, 0, (33, 21), (33, 33)):
                foreign = SCOPE._replace(**{name: bad})
                p = pending(notice(1, 1))
                self.assertFalse(p.observe(Notice(foreign, 1, frozenset({33}))))
                self.assertEqual(p.receive(Applied(foreign, 1, 1)), UNKNOWN)
        for v in (False, 1.0, -1, 0, 3, None):
            self.assertEqual(pending().receive(Applied(SCOPE, 1, v)), UNKNOWN)
        for v in ((0, 1), (64, 1), (1, True), (1,)):
            with self.assertRaises(ValueError):
                Pending(SCOPE, v, closed=True)

    def test_open_universe(self):
        for k in (1, 2, 3):
            p = pending(notice(1, k), closed=False)
            self.assertEqual(p.receive(Applied(SCOPE, 1, k.bit_count())), UNKNOWN)

    def test_duplicates(self):
        p = pending(*([notice(1, 1)]*4))
        self.assertEqual(p.receive(Applied(SCOPE, 1, 1)), Answer(1, 1, (1, 0), 1))
