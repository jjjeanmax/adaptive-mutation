"""Cross-check the compressed order ledger against explicit, unmerged assignments."""
from itertools import product
import unittest

from phase_request_handler_history import CATALOG, OPEN, UNKNOWN
from phase_request_shared_read import ANY_TIME, EXACT, SERVICE, Bound, Call, Unbound

OPENING = Call('POST', 5, OPEN, None)
READ = Call('GET', 5, CATALOG, 10)
SECOND = READ._replace(item=12)
OTHER = READ._replace(service=6)
LOST = Call('GET', 5, UNKNOWN, None)
ALL = EXACT | SERVICE | ANY_TIME


def receipt(line, status=200):
    return line, status


def issue(call, status=200):
    return call, status


def oracle(history, line, call):
    """Scan raw completed calls in reverse for the last applicable opening."""
    if call.method != 'GET' or call.kind != CATALOG:
        return 0
    for at, owner, prior, code in reversed(history):
        if owner == line and prior.method == 'POST' and prior.kind in (OPEN, UNKNOWN):
            if code != 200 or prior.kind != OPEN or prior.service != call.service:
                return 0
            start = at
            break
    else:
        return 0
    flags = 0
    for at, owner, prior, code in history:
        if (owner == line or prior.method != 'GET' or prior.kind != CATALOG
                or code != 200 or prior.service != call.service):
            continue
        if at > start:
            flags |= SERVICE
        if call.item is not None and prior.item == call.item:
            flags |= ANY_TIME
            if at > start:
                flags |= EXACT
    return flags


def exhaustive(trace):
    # Keep every assignment even if two branches agree on both pending calls.
    paths = [((), {})]
    predictions = []
    for at, (event, code) in enumerate(trace):
        later = []
        if isinstance(event, Call):
            outcomes = []
            for history, pending in paths:
                for line in (0, 1):
                    if line not in pending:
                        outcomes.append(oracle(history, line, event))
                        later.append((history, {**pending, line:(event, code)}))
            if not outcomes:
                raise ValueError('no free line')
            must, may = ALL, 0
            for outcome in outcomes:
                must &= outcome
                may |= outcome
            predictions.append((must, may))
        else:
            for history, pending in paths:
                if event not in pending:
                    continue
                call, recorded = pending[event]
                if recorded is not None and code != recorded:
                    continue
                rest = pending.copy()
                del rest[event]
                later.append((history + ((at, event, call, recorded),), rest))
            if not later:
                raise ValueError('incompatible response')
        paths = later
    return predictions


def actual(trace, swap):
    ledger, predictions = Unbound(), []
    for at, (event, code) in enumerate(trace):
        if isinstance(event, Call):
            predictions.append(ledger.begin(at, event))
            ledger.closed(code)
        else:
            ledger.returned(event ^ swap, at, code)
    return predictions


class KnownLines(unittest.TestCase):
    def test_strict_order_and_earlier_same_object(self):
        for other_at, expected in ((2, ANY_TIME), (3, ANY_TIME), (4, ALL)):
            for line in (0, 1):
                ledger = Bound()
                events = [(3, line, OPENING, True), (other_at, 1-line, READ, False)]
                for at, owner, call, changed in sorted(events):
                    ledger.returned(owner, at, call, 200, changed)
                self.assertEqual(ledger.observe(line, 5, READ), expected)
                self.assertEqual(ledger.observe(None, 5, READ), 0)
                self.assertEqual(ledger.observe(1-line, 5, READ), 0)
                self.assertEqual(ledger.observe(line, 5, OTHER), 0)
                self.assertEqual(ledger.observe(line, 5, LOST), 0)
                with self.assertRaises(ValueError):
                    ledger.observe(line, max(other_at, 3), READ)

    def test_binding_and_scope(self):
        b = Bound()
        b.returned(0, 1, OPENING, 200, True)
        b.returned(0, 2, READ, 200, False)
        b.returned(1, 3, OTHER, 200, False)
        b.returned(1, 4, READ, None, False)
        b.returned(1, 5, READ, 403, False)
        self.assertEqual(b.observe(0, 6, READ), 0)
        b.returned(1, 6, SECOND, 200, False)
        self.assertEqual(b.observe(0, 7, READ), SERVICE)
        self.assertEqual(b.observe(0, 7, SECOND._replace(item=None)), SERVICE)
        self.assertEqual(b.observe(0, 7, SECOND), ALL)
        b.returned(0, 7, OPENING, 200, True)
        self.assertEqual(b.observe(0, 8, SECOND), ANY_TIME)
        b.returned(0, 8, OPENING, 200, False)
        self.assertEqual(b.observe(0, 9, SECOND), 0)
        b.returned(0, 9, OPENING, 200, True)
        b.returned(0, 10, OPENING._replace(kind=UNKNOWN), None, False)
        self.assertEqual(b.observe(0, 11, SECOND), 0)
        with self.assertRaises(ValueError):
            b.returned(1, 9, READ, 200, False)


class UncertainLines(unittest.TestCase):
    def compare(self, trace):
        expected = exhaustive(trace)
        self.assertEqual(actual(trace, 0), expected)
        self.assertEqual(actual(trace, 1), expected)
        return expected[-1]

    def test_ambiguous_merges_and_overwrite(self):
        prefix = (issue(OPENING), receipt(0), issue(READ), issue(SECOND),
                  receipt(0), receipt(1), issue(LOST))
        # Without a known free line, an earlier exact match is only possible.
        # A forced free line below makes the service match certain.
        self.assertEqual(self.compare(prefix + (receipt(1), issue(LOST), issue(READ))),
                         (0, ALL))
        tail = prefix + (receipt(1), issue(READ), receipt(1), issue(LOST), issue(READ))
        self.assertEqual(self.compare(tail), (0, ALL))
        # Force the outstanding call to belong to line 1 using unequal codes.
        forced = prefix[:-1] + (issue(LOST, 403), issue(LOST), receipt(0), issue(READ))
        self.assertEqual(self.compare(forced), (SERVICE, ALL))
        overwrite = prefix[:-1] + (issue(READ), receipt(1), issue(LOST, 403),
                                   issue(LOST), receipt(0), issue(READ))
        self.assertEqual(self.compare(overwrite), (ALL, ALL))

    def test_all_short_histories(self):
        # Both lanes first open. Enumerate the order of the next two returns
        # and every combination of visible, lost and failed observations.
        prefix = (issue(OPENING), issue(OPENING), receipt(0), receipt(1))
        choices = (issue(READ), issue(SECOND), issue(OTHER), issue(READ, None),
                   issue(LOST, None), issue(OPENING), issue(OPENING, None),
                   issue(OPENING._replace(kind=UNKNOWN), None), issue(READ, 403))
        for a, b, line in product(choices, choices, (0, 1)):
            ends = (receipt(line, a[1] or 200), receipt(1-line, b[1] or 200))
            pair = (a, b) + ends
            for probe in (READ, SECOND, OTHER, LOST):
                self.compare(prefix + pair + (issue(probe),))
                self.compare(prefix + pair[:3] + (issue(probe),))

    def test_discard_inconsistent_streams(self):
        u = Unbound()
        with self.assertRaises(ValueError):
            u.closed(200)
        u.begin(0, READ)
        with self.assertRaises(ValueError):
            u.returned(1, 1, 200)
        u.closed(403)
        with self.assertRaises(ValueError):
            u.returned(0, 0, 403)
        with self.assertRaises(ValueError):
            u.returned(0, 1, 200)
        with self.assertRaises(ValueError):
            u.begin(2, READ)
        with self.assertRaises(ValueError):
            actual((issue(READ), issue(OTHER), issue(OPENING)), 0)
