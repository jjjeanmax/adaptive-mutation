"""Reproduce the negative control without time delays or new observations."""
from copy import deepcopy
import json
import unittest

import score243c as s

PIN = 'dfc20a2d2bff6004a22cb481aff5c8182493bfae783054d17e3ae74f141bbda2'


class Control(unittest.TestCase):
    def test_frozen(self):
        result = s.score(PIN)
        self.assertEqual(json.loads(json.dumps(result)), json.loads(s.DEST.read_bytes()))
        self.assertIsNone(result['timely'])
        for mode, data in result['results'].items():
            for key, masks in data['groups'].items():
                n, route, next_kind, _ = key.split('/')
                mistaken = (int(n) >= 4 and
                            (route == 'relay' or route == 'direct' and next_kind == 'info'))
                expected = (63, 63, 63, 63)
                if mistaken and mode == 'actual':
                    expected = (63, 2, 2, 2)
                if mistaken and mode == 'missing_status':
                    expected = (63, 63, 2, 63)
                self.assertEqual(masks, expected)

    def test_clock_and_sum(self):
        row = json.loads(s.TAPE.read_bytes())['records'][0]
        job = s.jobs()[0]
        broken = deepcopy(row)
        broken[0][-1][2] = broken[0][-2][3] + s.GAP
        with self.assertRaises(ValueError):
            s.verify(job, broken)
        row[1] += 1
        with self.assertRaises(ValueError):
            s.verify(job, row)

    def test_future_value_not_a_feature(self):
        calls = json.loads(s.TAPE.read_bytes())['records'][0][0]
        expected = s.replay(calls, 'actual')
        calls[-1][2:] = [None, None, None]
        self.assertEqual(expected, s.replay(calls, 'actual'))


if __name__ == '__main__':
    unittest.main()
