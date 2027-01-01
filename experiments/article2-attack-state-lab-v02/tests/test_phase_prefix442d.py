import unittest

from phase_prefix442d import Prefix
from phase_retirement442b import ConsistentRetirement
from phase_short_memory424 import ShortMemory


def observer():
    base = ShortMemory(3, {
        ((), 'G'): 2,
        ((), 'C'): 1,
        ((('G', None),), 'D'): 8,
        ((('C', None),), 'D'): 16,
    })
    return Prefix(ConsistentRetirement(base, []))


class PrefixTest(unittest.TestCase):
    def test_return_line_does_not_identify_which_request(self):
        x = observer()
        self.assertEqual(x.issue('G'), (2, 2))
        x.registered(False)
        self.assertEqual(x.issue('C'), (1, 1))
        x.registered(False)
        x.returned(0)
        self.assertEqual(x.issue('D'), (8 | 16, 0))
        x.registered(False)
        x.returned(1)
        x.returned(0)
        x.check_end()

    def test_one_known_return(self):
        x = observer()
        x.issue('G')
        x.registered(False)
        x.returned(1)
        self.assertEqual(x.issue('D'), (63, 8))
        with self.assertRaises(ValueError):
            x.check_end()

    def test_both_busy(self):
        x = observer()
        for op in 'GC':
            x.issue(op)
            x.registered(False)
        with self.assertRaises(ValueError):
            x.issue('C')

    def test_malformed_stream(self):
        with self.assertRaises(ValueError):
            observer().returned(0)
        with self.assertRaises(ValueError):
            observer().registered(False)
        x = observer()
        x.issue('D')
        with self.assertRaises(ValueError):
            x.registered(None)

    def test_notice_only_after_completed_operation(self):
        model = ConsistentRetirement(ShortMemory(3, {}), [[('H', 200, 1)]*3])
        x = Prefix(model)
        for i in range(3):
            self.assertEqual(x.issue('H'), (63, 63))
            x.registered(i == 2)
            x.returned(0)
        self.assertEqual(x.issue('C'), (2, 63))
        x.registered(False)
        x.returned(0)
        x.check_end()
