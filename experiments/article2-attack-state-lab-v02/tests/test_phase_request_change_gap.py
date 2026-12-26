import unittest

from phase_request_change_gap import LocalChange, LIMIT, NAMES
from phase_request_series import Link


def append(obs, t, value, *, gap=False, before='id', after='id'):
    rid = str(t)
    item, = obs.begin(t, ((rid,before),), bytes([value]), complete=True, gap=gap)
    if not obs.close((Link(rid,after),), verified=True):
        raise AssertionError('close failed')
    return item


class Gaps(unittest.TestCase):
    def test_intervening_ambiguous_request(self):
        for sequence in ((1,1,63,8,8), (1,63,1,8,9,8)):
            obs = LocalChange()
            for t, value in enumerate(sequence):
                item = append(obs, t, value)
                self.assertEqual(value,item.phases)
                self.assertEqual(len(item.signals),len(NAMES))
            self.assertIsNone(item.signals[1])
            self.assertEqual(item.signals[-1][3:],(1,8,True))
            self.assertIsNone(append(obs, t+1, 63).signals[-1])

    def test_gap_and_expiry_are_line_specific(self):
        for at, gap, expect in ((LIMIT,False,True),(LIMIT+1,False,False),(8,True,False)):
            obs = LocalChange()
            append(obs, 0, 4)
            append(obs, 1, 4)
            append(obs, at-1, 8, before='x', after='x')
            append(obs, at, 16, gap=gap)
            self.assertEqual(bool(obs.state['x'][0]), not gap)
            ans = append(obs, at+1, 16)
            self.assertEqual(bool(ans.signals[-1]),expect)

    def test_no_revival_by_gap(self):
        obs = LocalChange()
        append(obs, 1, 4, after='next')
        value, = obs.begin(2, (('two','id'),), b'\1', complete=True, gap=True)
        self.assertFalse(obs.valid)
        self.assertEqual(value.phases, 63)
        self.assertEqual(value.signals, (None,)*len(NAMES))

    def test_unknown_integrity_fails_closed(self):
        obs = LocalChange()
        obs.begin(2,(('id','a'),),b'\1',complete=True,gap=1)
        self.assertFalse(obs.valid)
