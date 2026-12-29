import unittest

from phase_request_single_extension import Call, Result, Seen, GAP
from phase_request_prefix_evidence import PrefixEvidence
from phase_request_opening_ledger import Authorization, Receipt, OpeningLedger


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.model = PrefixEvidence()
        self.seen = ()
        self.line = 'a'
        self.at = 0

    def request(self, mask, op=2, *, success=True, reset=False, gap=10,
                site=0, confirm=True, accepted=True):
        self.at += gap
        token = 'n' + str(self.at)
        q = Call(token, self.line, 'POST' if op in (3, 4) else 'GET', site, op)
        out = self.model.issue(mask, self.at, q, self.seen if confirm else (), changed=reset)
        if op == 3 and success:
            self.line = 'new' + self.line
        reply = Result(token, self.line, 200 if success else 401, op==5)
        self.model.close(reply, success if op==3 and accepted else None,
                         verified=op==3 and accepted)
        self.assertFalse(self.model.stopped)
        self.seen = (Seen(token, self.line, self.at+1),)
        return out

    def test_partial_prefix_returns_set_without_singleton(self):
        self.assertEqual(self.request(2).combined, 2)
        out = self.request(2)
        self.assertEqual((out.widen, out.force, out.combined), (11, 1, 11))

    def test_no_feedback(self):
        self.request(4, 3)
        self.request(8)
        self.assertEqual(self.request(25).combined, 8)
        self.assertEqual(self.request(25).combined, 25)

    def test_transfer_stops_extension(self):
        self.request(4, 3)
        self.request(16, 4)
        self.request(8)
        out = self.request(25)
        self.assertEqual((out.once, out.opened, out.restricted, out.combined), (8, 8, 25, 25))

    def test_missing_open_not_a_proof(self):
        self.request(8)
        out = self.request(25)
        self.assertEqual((out.once, out.combined), (8, 25))

    def test_open_needs_independent_confirmation(self):
        self.request(4, 3, accepted=False)
        self.request(8)
        self.assertEqual(self.request(25).combined, 25)

    def test_failed_call(self):
        self.request(1, success=False)
        self.assertEqual(self.request(2).combined, 2)

    def test_expired_and_reset(self):
        self.request(2)
        self.assertEqual(self.request(2, gap=GAP+1).combined, 2)
        self.assertEqual(self.request(2, gap=GAP).combined, 11)
        self.assertEqual(self.request(2, reset=True).combined, 2)

    def test_site_changes_or_missing_receipt(self):
        self.request(1)
        self.assertEqual(self.request(2, site=1).combined, 2)
        self.assertEqual(self.request(2, site=1, confirm=False).combined, 2)

    def test_wrong_receipt_disables_revision(self):
        self.request(1)
        self.seen = (self.seen[0]._replace(after='other'),)
        q = Call('next', self.line, 'GET', 0, 2)
        self.assertEqual(self.model.issue(2, 20, q, self.seen).combined, 2)
        self.assertTrue(self.model.stopped)


class JoinTests(unittest.TestCase):
    def setUp(self):
        self.a = Authorization('e', 'old', 'new', 's', 2, True)
        self.r = Receipt('e', 'old', 'new', 3, 4, True)
        self.ledger = OpeningLedger()
        self.ledger.register(self.a)

    def test_positive_once(self):
        self.ledger.register(self.r)
        self.assertEqual(self.ledger.first(5, 's', 'new'), (self.a, self.r))
        self.assertIsNone(self.ledger.first(6, 's', 'new'))

    def test_no_revision_if_receipt_arrives_late(self):
        self.assertIsNone(self.ledger.first(3, 's', 'new'))
        self.ledger.register(self.r)
        self.assertIsNone(self.ledger.first(5, 's', 'new'))

    def test_tied_not_evidence(self):
        self.ledger.register(self.r)
        self.assertIsNone(self.ledger.first(4, 's', 'new'))

    def test_site(self):
        self.ledger.register(self.r)
        self.assertIsNone(self.ledger.first(5, 'elsewhere', 'new'))

    def test_fork(self):
        self.ledger.register(self.a._replace(token='conflict'))
        self.ledger.register(self.r)
        self.assertIsNone(self.ledger.first(5, 's', 'new'))

    def test_duplicate(self):
        self.ledger.register(self.r)
        self.ledger.register(self.r)
        self.assertIsNone(self.ledger.first(5, 's', 'new'))

    def test_reset(self):
        self.ledger.discontinuity(3)
        self.ledger.register(self.r)
        self.assertIsNone(self.ledger.first(5, 's', 'new'))

    def test_unrelated_opening(self):
        self.ledger.register(self.r._replace(before='other'))
        self.assertIsNone(self.ledger.first(5, 's', 'new'))

    def test_bad_order(self):
        with self.assertRaises(ValueError):
            self.ledger.register(self.r._replace(received=1))

    def test_auth_after_report(self):
        self.ledger.register(self.r._replace(stamp=1))
        self.assertIsNone(self.ledger.first(5, 's', 'new'))
