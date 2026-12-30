import unittest

from phase_request_lineage371 import (
    Change, Origin, WorkOrigin, diagnostic, observed_change, preserve,
)


class TestOrigin(unittest.TestCase):
    def setUp(self):
        self.w = WorkOrigin(b'g1')
        self.w.pending(b'p', b'k')
        self.w.returned(b'r', b'k')

    def test_equal_keys_distinct_causes(self):
        for parent, result in [(b'p', Origin.SCHEDULE), (b'r', Origin.RESPONSE)]:
            self.w.derive(parent+b'1', b'k', (parent,))
            self.w.derive(parent+b'2', b'k', (parent+b'1',))
            self.assertEqual(self.w.selected(b'g1', parent+b'2', b'k'), result)

    def test_cannot_invent_source(self):
        for i,parents in enumerate([(b'p', b'r'), (), (b'?',), (b'p', b'?')]):
            name = bytes([i])
            self.w.derive(name, b'k', parents)
            self.assertIs(self.w.selected(b'g1', name, b'k'), Origin.UNKNOWN)

    def test_scope_and_version(self):
        self.assertIs(self.w.selected(b'g2', b'p', b'k'), Origin.UNKNOWN)
        self.w.derive(b'x', b'v2', (b'r',))
        self.assertIs(self.w.selected(b'g1', b'x', b'v2'), Origin.UNKNOWN)
        self.assertIs(self.w.selected(b'g1', b'r', b'v2'), Origin.UNKNOWN)
        self.w.close()
        self.assertIs(self.w.selected(b'g1', b'r', b'k'), Origin.UNKNOWN)
        with self.assertRaises(ValueError):
            self.w.returned(b'n', b'v')

    def test_no_reuse(self):
        with self.assertRaises(ValueError):
            self.w.returned(b'p', b'k')
        with self.assertRaises(ValueError):
            self.w.pending(b'late', b'k')
        with self.assertRaises(ValueError):
            self.w.derive(b'new', b'k', b'p')

    def test_delta(self):
        for end,result in [((0,2),Change.SETTLED), ((1,3),Change.EXTENDED),
                           (None,Change.UNKNOWN), ((0,3),Change.UNKNOWN),
                           ((1,2),Change.UNKNOWN)]:
            self.assertIs(observed_change((1,2),end), result)
        with self.assertRaises(ValueError):
            observed_change((True,1), (0,1))

    def test_consensus(self):
        for x in Origin:
            for y in Change:
                a,b,c = diagnostic(x,y)
                self.assertEqual(c, a | b)
                self.assertEqual(c in (1,8), a == b and a != 9)

    def test_protection(self):
        self.assertEqual(preserve(None), 63)
        for mask in range(1,64):
            self.assertEqual(preserve(mask) & mask, mask)
            self.assertEqual(preserve(mask) & 9, 9)
        for bad in [True, 0, 64, -1]:
            with self.assertRaises(ValueError):
                preserve(bad)
