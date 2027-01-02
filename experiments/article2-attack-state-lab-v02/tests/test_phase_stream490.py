"""Only the open request can receive its own completion."""
import unittest
from unittest.mock import patch, Mock

from phase_line489 import learn
from phase_refine485c import METHODS
from phase_stream490 import Stream


class TestStream(unittest.TestCase):
    def setUp(self):
        tables = learn([[('G', 0)] * 60, [('O', 3)] * 60])
        self.rules = Mock()
        self.rules.choose.return_value = (9,) * len(METHODS)
        product = Mock()
        self.lane = product.start.return_value
        self.lane.request.return_value = (0, 0, 9, 8)
        with patch("phase_stream490.Legacy") as old:
            self.s = Stream(((), product, self.rules, (tables, tables)))
            self.legacy = old.return_value
            self.legacy.issue.return_value = 9

    def test_before_reply(self):
        self.assertEqual(self.s.issue("C"), (9, 9, 8))
        self.legacy.finish.assert_not_called()
        self.s.finish(204)
        self.s.issue("O")
        self.legacy.issue.assert_called_with(1, "POST", "O")
        self.rules.choose.assert_called_with("O", ("C", 204), (9, 9, 8))

    def test_gap(self):
        self.s.issue("G")
        self.s.finish(200)
        self.assertEqual(self.s.issue(None), (0, 0, 0))
        with self.assertRaises(ValueError):
            self.s.finish(200)
        self.s.finish(None)
        self.lane.completed.assert_called_with(None)
        self.s.issue("G")
        self.legacy.issue.assert_called_with(2, "GET", "G")
        self.rules.choose.assert_called_with("G", (None, None), (9, 9, 8))

    def test_contract(self):
        with self.assertRaises(RuntimeError):
            self.s.finish(200)
        with self.assertRaises(ValueError):
            self.s.issue("bad")
        self.s.issue("H")
        with self.assertRaises(RuntimeError):
            self.s.issue(None)
        with self.assertRaises(ValueError):
            self.s.finish(True)
        self.s.finish(403)
        self.legacy.finish.assert_called_once_with(403)

    def test_refine_without_changing_controls(self):
        for _ in range(5):
            out = self.s.issue("G")
            self.s.finish(200)
        self.assertEqual(out, (9, 1, 8))
        self.rules.choose.return_value = (8,) * len(METHODS)
        self.assertEqual(self.s.issue("G"), (8, 8, 8))
