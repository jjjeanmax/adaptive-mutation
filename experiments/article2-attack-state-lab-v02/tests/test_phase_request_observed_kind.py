import unittest

from phase_request_observed_kind import Observed, Stream, m


class Model:
    _index = 1

    def stream(self):
        return Stream(self)

    def _get(self, index, group, buf, size):
        # Expose current and past ambiguity separately without a test DLL.
        a = 1 if group & (group - 1) == 0 else 3
        b = a if buf[0] == m.START or int(buf[0]).bit_count() == 1 else a | 4
        return a | (b << 6)


class TestObserved(unittest.TestCase):
    def setUp(self):
        self.s = Observed(Model())

    def test_preview_does_not_refine_history(self):
        self.assertEqual(self.s.open(0, 'GET', None), (3, 3))
        self.assertEqual(self.s.preview(0, 'G'), (1, 1))
        self.s.close(0, 200)
        self.assertEqual(self.s.open(1, 'GET', 'G'), (1, 5))

    def test_only_confirmed_past(self):
        self.assertEqual(self.s.open(0, 'GET', None), (3, 3))
        self.s.close(0, 200, confirmed='G')
        self.assertEqual(self.s.open(1, 'GET', 'G'), (1, 1))

    def test_drop_does_not_recover_status(self):
        self.s.open(0, 'GET', None)
        self.s.preview(0, 'R')
        self.s.close(0, None, confirmed='R')
        self.assertEqual(self.s._history[0], m.symbols(m.choices('GET', 'R'), None))
        self.assertEqual(self.s.open(1, 'GET', 'G'), (1, 5))

    def test_identity(self):
        for seq in [False, '0', 1, -1]:
            self.assertRaises(ValueError, self.s.open, seq, 'GET', None)
        self.s.open(0, 'GET', None)
        self.assertRaises(ValueError, self.s.preview, 1, 'G')
        self.assertRaises(ValueError, self.s.close, 1, 200)
        self.s.close(0, None)
        self.assertRaises(ValueError, self.s.preview, 0, 'G')

    def test_conflict(self):
        self.s.open(0, 'GET', 'G')
        for op in ('O', 'R', None):
            self.assertRaises(ValueError, self.s.preview, 0, op)
        self.assertRaises(ValueError, self.s.close, 0, 200, confirmed='R')
        self.s.close(0, 200, confirmed='G')

    def test_contradictory_copy(self):
        self.s.open(0, 'GET', None)
        self.s.preview(0, 'G')
        self.assertRaises(ValueError, self.s.preview, 0, 'R')
        self.assertRaises(ValueError, self.s.close, 0, 200, confirmed='R')
        self.s.close(0, None)

    def test_lifecycle(self):
        self.assertRaises(ValueError, self.s.preview, 0, 'R')
        self.assertRaises(ValueError, self.s.close, 0, 200)
        self.s.open(0, 'GET', None)
        self.assertRaises(ValueError, self.s.open, 0, 'GET', None)
        self.assertRaises(TypeError, self.s.finish, 200)
        self.assertRaises(TypeError, self.s.issue, 'GET', None)
        self.s.close(0, 200)
