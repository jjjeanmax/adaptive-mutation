import unittest
from types import SimpleNamespace
from unittest.mock import patch

from quality_clock_fixture441 import pace_software_clock


class Writer:
    def __init__(self):
        self.submissions = []
        self.ready = {}

    def submit(self, query, pair, *, deadline_monotonic):
        self.submissions.append((query, pair, deadline_monotonic))

    def completed(self):
        return dict(self.ready)


class SoftwareClockTest(unittest.TestCase):
    def setUp(self):
        instance = SimpleNamespace(writer_class=Writer)
        pace_software_clock(instance)
        self.writer = instance.writer_class()

    def test_wait_for_matching_writer_completion_only(self):
        self.writer.ready[0] = {}
        def finish(_):
            self.writer.ready[1] = {}
        with patch('quality_clock_fixture441.time.sleep',side_effect=finish) as sleep:
            self.writer.submit(1,{'source':1},deadline_monotonic=10)
        sleep.assert_called_once()
        self.assertEqual(self.writer.submissions,[(1,{'source':1},10)])
        self.assertIsNot(type(self.writer),Writer)

    def test_writer_failure_is_visible(self):
        with patch.object(self.writer,'completed',side_effect=OSError('writer failed')):
            with self.assertRaisesRegex(OSError,'writer failed'):
                self.writer.submit(2,{},deadline_monotonic=11)

    def test_timeout_does_not_publish(self):
        with patch('quality_clock_fixture441.time.monotonic',side_effect=[5,21]):
            with self.assertRaises(TimeoutError):
                self.writer.submit(3,{},deadline_monotonic=12)
        self.assertNotIn(3,self.writer.completed())
