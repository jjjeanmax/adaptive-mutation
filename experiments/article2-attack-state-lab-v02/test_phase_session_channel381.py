"""381. Synthetic ordering, identity and lifecycle checks only."""
from itertools import permutations
import unittest

from phase_session_channel381 import ChannelHistory


def event(key="s", act="read", channel="api", actor="a", other=False):
    return actor, key, act, other, channel


class ChannelTests(unittest.TestCase):
    def test_strict_prefix_and_distinct_seconds(self):
        h = ChannelHistory()
        self.assertEqual(h.predict(0, "a", "api"), (None, None))
        h.ingest(0, [event(), event(), event(act="write")])
        first = h.predict(1, "a", "api")
        self.assertEqual(first.previous, "s")
        self.assertIsNone(first.repeated)
        h.ingest(1, [])
        h.ingest(2, [event(actor="b"), event(channel="other")])
        self.assertEqual(h.predict(6, "a", "api"), first)
        h.ingest(6, [event()])
        self.assertEqual(h.predict(7, "a", "api"), ("s", "s"))
        self.assertEqual(h.predict(7, "b", "api"), first)
        self.assertEqual(h.predict(7, "a", "other"), first)
        self.assertEqual(h.predict(7, "b", "other"), (None, None))
        h.ingest(7, [event("t")])
        self.assertEqual(h.predict(8, "a", "api"), ("t", None))

    def test_tied_keys_break_both_predictions(self):
        for rows in permutations([event(), event("t"), event(act="write")]):
            h = ChannelHistory()
            h.ingest(1, [event()])
            h.ingest(2, rows)
            self.assertEqual(h.predict(3, "a", "api"), (None, None))
            h.ingest(3, [event()])
            self.assertEqual(h.predict(4, "a", "api"), ("s", None))

    def test_cross_channel_close_and_reopen(self):
        for close in ("log_out", "close_session"):
            h = ChannelHistory()
            h.ingest(1, [event(), event(actor="b"), event(channel="other")])
            h.ingest(2, [event(act="close_session", other=True)])
            self.assertEqual(h.predict(3, "a", "api"), ("s", "s"))
            h.ingest(3, [event(act=close, channel="portal")])
            h.ingest(4, [event(), event(act="log_in", channel="portal", other=True)])
            for channel in ("api", "portal", "other"):
                self.assertEqual(h.predict(5, "a", channel), (None, None))
            self.assertEqual(h.predict(5, "b", "api"), ("s", None))
            h.ingest(5, [event(act="log_in", channel="portal")])
            self.assertEqual(h.predict(6, "a", "portal"), ("s", None))
            self.assertEqual(h.predict(6, "a", "other"), (None, None))
            h.ingest(6, [event(channel="other")])
            self.assertEqual(h.predict(7, "a", "other"), ("s", None))

    def test_login_starts_fresh_generation(self):
        for rows in permutations([event(act="log_in"), event(channel="other")]):
            h = ChannelHistory()
            h.ingest(1, [event(), event(channel="other")])
            h.ingest(2, rows)
            self.assertEqual(h.predict(3, "a", "api"), ("s", None))
            self.assertEqual(h.predict(3, "a", "other"), (None, None))
            h.ingest(3, [event(act="log_in")])
            self.assertEqual(h.predict(4, "a", "api"), ("s", None))

    def test_simultaneous_open_close_blocks_key(self):
        for rows in permutations([event(act="log_in"), event(act="log_out"),
                                  event(channel="other")]):
            h = ChannelHistory()
            h.ingest(1, rows)
            h.ingest(2, [event()])
            self.assertEqual(h.predict(3, "a", "api"), (None, None))
            self.assertEqual(h.predict(3, "a", "other"), (None, None))
            h.ingest(3, [event(act="log_in")])
            self.assertEqual(h.predict(4, "a", "api"), ("s", None))

    def test_invalid_input_is_atomic(self):
        h = ChannelHistory()
        h.ingest(3, [event()])
        for stamp in (-1, 2, 3, 4.0, True, None):
            with self.assertRaises(ValueError):
                h.ingest(stamp, [])
            with self.assertRaises(ValueError):
                h.predict(stamp, "a", "api")
        for row in (event(actor="system"), event(actor=""), event(channel=" "),
                    event(act=""), event(key=None), event(other=1), ("short",)):
            with self.assertRaises(ValueError):
                h.ingest(4, [event(act="log_out"), row])
            self.assertEqual(h.predict(4, "a", "api"), ("s", None))
        with self.assertRaises(ValueError):
            h.predict(4, "system", "api")
        h.ingest(4, [event()])
        self.assertEqual(h.predict(5, "a", "api"), ("s", "s"))
