import unittest

from phase_restore_gate import RestoreGate


class RestoreGateTest(unittest.TestCase):
    def test_strict_has_priority(self):
        for membership in range(64):
            gate=RestoreGate(frozenset(v for v in range(6) if membership & (1<<v)))
            for q in range(6):
                self.assertEqual(gate.apply(q,q),q)
                self.assertEqual(gate.apply(6,q),q if membership & (1<<q) else 6)
                with self.assertRaises(ValueError):
                    gate.apply(q,(q+1)%7)
            self.assertEqual(gate.apply(6,6),6)

    def test_invalid_inputs(self):
        for bad in [6, -1, True, 2.0, '3']:
            with self.assertRaises(ValueError):
                RestoreGate(frozenset([bad]))
        with self.assertRaises(ValueError):
            RestoreGate({1})
        gate=RestoreGate(frozenset())
        for bad in [7, -1, True, 1.0, '1', None]:
            with self.assertRaises(ValueError):
                gate.apply(bad,6)
            with self.assertRaises(ValueError):
                gate.apply(6,bad)
