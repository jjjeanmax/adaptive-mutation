"""Receipt and deadline accounting on neutral examples and anonymized records."""
from collections import Counter, defaultdict
import json
import unittest
import zlib

import budget253
import score253 as s


def event():
    n = len(zlib.compress(s.s.x.u.h.prev.b.z.BODY[:4096]))
    return [0, 1, 63, 0, 100, 8, 24, 27, 30, 34, True, 1, 63, n, 11, 20]


def evaluate(row, ledger=None):
    if ledger is None:
        ledger = [[0, 1, 63, row[13]]]
    run = [[[5, 15, 60, [row]]], ledger]
    stats = Counter()
    result = s.concurrent(run, True, [[(0, tuple(event()[:5]))]], 0, 4096,
                          defaultdict(list), stats)
    return result, stats


class Timing(unittest.TestCase):
    def test_strict_order(self):
        row = event()
        for deadline, label in ((15, 'issued_late'), (20, 'received_late'),
                                (24, 'ready_late'), (27, 'checked_late'), (28, 'confirmed')):
            c = budget253.classify(15, 20, row, deadline, 1)
            self.assertEqual(c[label], 1)
            self.assertEqual(sum(c[key] for key in budget253.STAGES), 1)
        row[7] = row[8]
        self.assertEqual(budget253.classify(15, 20, row, 31, 1)['clock_tie'], 1)

    def test_no_copy(self):
        row = event()
        row[7], row[10], row[11], row[15] = -1, False, 63, -1
        result, stats = evaluate(row, [[-1, 63, 63, row[13]]])
        self.assertEqual(result[0][0], -1)
        self.assertEqual(stats['no_copy'], 1)
        self.assertEqual(stats['late_group'], 1)
        c = budget253.classify(15, -1, row, 45, 1)
        self.assertEqual(c['unavailable'], 1)
        self.assertEqual(c['strict'], 0)
        self.assertEqual(c['confirmed'], 0)

    def test_successful_ledger(self):
        row = event()
        result, stats = evaluate(row)
        self.assertEqual(result, [(20, row[:14])])
        self.assertEqual(stats['before_ready'], 1)
        with self.assertRaises(ValueError):
            evaluate(row, [[0, 1, 63, row[13]+1]])

    def test_wrong_times_and_masks(self):
        for field, value in ((15, 12), (15, 28), (14, 7), (15, -1), (12, 4), (7, 23), (0, 1)):
            with self.subTest(field=field):
                row = event()
                row[field] = value
                with self.assertRaises(ValueError):
                    evaluate(row)

    def test_missing_receipt_not_early(self):
        row = event()
        baseline = (20, row[:14])
        row[7], row[10], row[11], row[15] = -1, False, 63, -1
        miss = (-1, row[:14])
        flat = {key: [baseline if key!='overlap' else miss] for key in s.ARMS}
        summary = defaultdict(lambda: defaultdict(Counter))
        delays = defaultdict(lambda: defaultdict(list))
        result = s.score('x', flat, [30], [(0, 0, 0, 0)], [], set(), [], summary, delays)
        self.assertEqual(result['overlap']['all']['strict'], 0)
        self.assertEqual(result['overlap']['all']['confirmed'], 0)
        self.assertEqual(result['serial']['all']['confirmed'], 1)

    def test_aggregate_identity(self):
        data = json.loads(s.OUT.read_bytes())
        bounds = json.loads(budget253.OUT.read_bytes())
        account = json.loads((s.HERE/'account253.json').read_bytes())
        self.assertEqual(data['records'], s.digest(s.x.OUT))
        self.assertEqual(account['records'], data['records'])
        self.assertEqual(account['module'], s.digest(s.x.LAB/'phase_request_accounted_receiver.py'))
        self.assertEqual(bounds['records'], data['records'])
        for key, block in data['timing'].items():
            c = bounds['conditions'][key]['all']
            self.assertEqual(sum(c.get(stage, 0) for stage in bounds['stages']), 6088)
            self.assertEqual(c.get('confirmed', 0), block['all']['confirmed'])
            self.assertLessEqual(block['all']['confirmed'], c['both_before'])
            for col in ('n', 'issued', 'strict', 'confirmed', 'local', 'own', 'excluded'):
                self.assertEqual(sum(block['q'+str(i)][col] for i in range(6)), block['all'][col])
        self.assertEqual(len(data['timing']), 24)
        self.assertEqual(len(data['runs']), 96)
        self.assertEqual(sum(v.get('no_copy', 0) for v in data['copies'].values()), 108)
