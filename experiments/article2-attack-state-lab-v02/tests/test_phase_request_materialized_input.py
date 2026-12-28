import unittest

from phase_request_materialized_input import Check, Entry, Ledger, Retry, compare


SCOPE = ('s', 'task', 'slot', 'doc', 'v', 'recipient')
FIRST = Entry(SCOPE, 7, 1, 'a', 'rollback', 10, 11)
SECOND = Entry(SCOPE, 7, 2, 'b', 'commit', 20, 21)
BOOK = Ledger(SCOPE, 7, 25, 50, True, (FIRST,))
CURRENT = Retry(SCOPE, 7, 'c', 30, 31)
UNKNOWN = Check('unknown', 8)


def check(book=BOOK, current=CURRENT, cut=40, mask=8):
    return compare(book, current, cut, mask)


class TestMaterializedInput(unittest.TestCase):
    def test_outcomes_only_widen_for_documented_retry(self):
        for entries, status, restore in (
                ((FIRST,), 'rollback', True),
                ((FIRST, SECOND._replace(outcome='rollback')), 'rollback', True),
                ((FIRST, SECOND), 'restored', False),
                ((FIRST._replace(outcome='commit'),), 'committed', False),
                ((FIRST._replace(outcome='ack_lost'),), 'ack_lost', True),
                ((FIRST, SECOND._replace(outcome='ack_lost')), 'ack_lost', True)):
            for mask in range(1, 64):
                result = check(BOOK._replace(entries=entries), mask=mask)
                self.assertEqual(result, Check(status, mask | int(restore)))

    def test_foreign_record_or_ledger(self):
        for i in range(len(SCOPE)):
            other = SCOPE[:i] + ('other',) + SCOPE[i+1:]
            for book in (BOOK._replace(scope=other),
                         BOOK._replace(entries=(FIRST._replace(scope=other),)),
                         BOOK._replace(entries=(FIRST, SECOND._replace(scope=other)))):
                self.assertEqual(check(book), Check('foreign', 8))

    def test_prefix_required_and_revision_cannot_be_reused(self):
        for book in (None, BOOK._replace(complete=False), BOOK._replace(complete=1),
                     BOOK._replace(entries=()), BOOK._replace(entries=[FIRST]),
                     BOOK._replace(revision=6), BOOK._replace(expires=40),
                     BOOK._replace(received=40), BOOK._replace(received=10)):
            self.assertEqual(check(book), UNKNOWN)
        for attrs in (dict(attempt='a'), dict(attempt='  '), dict(revision=8),
                      dict(at=10), dict(at=32), dict(received=40), dict(at=False),
                      dict(scope=SCOPE[:-1])):
            self.assertEqual(check(current=CURRENT._replace(**attrs)), UNKNOWN)

    def test_malformed_prior_attempt(self):
        for attrs in (dict(revision=6), dict(number=True), dict(number=2),
                      dict(scope=SCOPE[1:]), dict(outcome='timeout'),
                      dict(attempt=''), dict(received=26), dict(received=9),
                      dict(at=-1), dict(at=2.5)):
            self.assertEqual(check(BOOK._replace(entries=(FIRST._replace(**attrs),))),
                             UNKNOWN)
        for mask in (False, 0, -1, 64, 1.0, None):
            self.assertEqual(check(mask=mask), Check('unknown', 63))

    def test_no_second_attempt_after_terminal_commit(self):
        for outcome in ('commit', 'ack_lost'):
            entries = (FIRST._replace(outcome=outcome), SECOND)
            self.assertEqual(check(BOOK._replace(entries=entries)), UNKNOWN)
        for attrs in (dict(number=3), dict(attempt='a'), dict(at=10)):
            entries = (FIRST, SECOND._replace(**attrs))
            self.assertEqual(check(BOOK._replace(entries=entries)), UNKNOWN)

    def test_late_evidence_available_strictly_before_cut(self):
        late = FIRST._replace(received=38)
        book = BOOK._replace(entries=(late,), received=39)
        self.assertEqual(check(book, cut=39), UNKNOWN)
        self.assertEqual(check(book), Check('rollback', 9))
        after = late._replace(at=31)
        self.assertEqual(check(book._replace(entries=(after,))), UNKNOWN)
