"""Reconcile 243 with sealed 242 observations, without the external archives."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import score243 as s


class ShiftReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.new, cls.old = s.load(), s.previous.load()
        cls.report = json.loads(s.OUT.read_bytes())

    def test_reset_and_changed_positions(self):
        self.assertEqual(self.report['program'], sha256(Path(s.__file__).read_bytes()).hexdigest())
        self.assertEqual(self.report['forecasts'], s.LOCK)
        self.assertIsNone(self.report['delivery'])
        self.assertIsNone(self.report['corporate'])
        old = json.loads(s.previous.OUT.read_bytes())['summary']
        for mode in s.MODES:
            baseline = self.report['totals'][mode+'/reset']
            for field in ('total', 'phases', 'first', 'tied'):
                self.assertEqual(baseline[field], old[mode+'/control'][field])
            changed, tags = Counter(), Counter()
            for i in range(12):
                key = f'{mode}/control/{i}'
                rows, codes = map(s.unpack, self.old['records'][key])
                proposed = s.unpack(self.new['r08b'][key])
                self.assertEqual((len(rows), len(proposed)), (4*len(codes), 3*len(codes)))
                tags.update(codes)
                for j, code in enumerate(codes):
                    for arm, mask in zip(s.ARMS, proposed[3*j:3*j+3], strict=True):
                        if mask != rows[4*j]:
                            self.assertEqual((code, rows[4*j], rows[4*j+2]), (6, 63, 1))
                            self.assertIn(mask, (1, 2))
                            changed[arm] += 1
            self.assertEqual((sum(tags.values()), tags[1], sum(tags[k] for k in range(3,7))),
                             (6088, 23, 120))
            for arm in s.ARMS:
                key = mode+'/'+arm
                self.assertEqual(changed[arm], self.report['totals'][key]['changed']['n'])
                self.assertEqual(changed[arm], self.report['pause'][key]['delta']['n'])

    def test_one_successor_for_a_tied_pair(self):
        # Two requests at one transition, one at the next, two successors.
        heads = [((0, 1), (2,)), ((3,), (4,))]
        cases = [(SimpleNamespace(phase=1), dict(same_inclusive=a, same_strict=b), ())
                 for a,b in heads]
        refs = [(0, 0, None, 1, 0, True)]*5
        with patch.object(s.old.edge.order, 'ordering', return_value=()), \
                patch.object(s.old.edge, 'cases', return_value=cases):
            _, _, groups = s.transition_sets({}, refs, {0, 1, 3})
        self.assertEqual(groups, [(2,), (4,)])

    def test_boundary_and_groups(self):
        for key, p in self.report['pause'].items():
            clean = key.startswith('clean/')
            self.assertEqual(p['boundary'], dict(n=17, before=14, after=3, tied=17,
                                                 old_zero=17, equal_return=17, positive=0))
            self.assertEqual(p['following'], dict(changes=14, available=14, excluded=0,
                                                  linked=14 if clean else 13, room=1, linked_room=1))
            self.assertEqual((p['registered/q1']['n'], p['ordered/q1']['n'], p['prior/q0']['n']),
                             (17, 3, 120))
            if not key.endswith('/reset'):
                expected = 17 if clean else 12 if key.endswith('/tolerant') else 11
                self.assertEqual(p['registered/q1']['linked'], expected)
                self.assertEqual(p['ordered/q1']['linked'], 3 if clean else 2)
                self.assertEqual(p['prior']['excluded'], expected + (3 if clean else 2))

    def test_unbound_transfer(self):
        for mode in s.MODES:
            counts = Counter()
            for part, table in self.report['transfer'].items():
                raw = b''.join(map(s.unpack, self.new['transfer'][part][mode]))
                status = Counter(raw[::4])
                cov = table[mode+'/coverage']
                self.assertEqual((status.total(), status[1]+status[2], status[2]),
                                 (cov['n'], cov['possible'], cov['certain']))
                self.assertEqual(table[mode+'/possible_only']['unknown'], status[1])
                counts.update(cov)
                counts['q1'] += table.get(mode+'/strict/q1', {}).get('n', 0)
                for j, arm in enumerate(s.ARMS, 1):
                    entry = table[mode+'/'+arm]
                    masks = Counter(raw[j::4])
                    self.assertLessEqual(set(masks), {3, 63})
                    self.assertEqual(masks[3], entry.get('disagreement', 0))
                    self.assertEqual(entry['unknown']+cov['unknown_owner'], status[2])
                    self.assertEqual(entry['right']+entry['excluded'], 0)
            self.assertEqual(counts, dict(n=223162, possible=20210, certain=157, unknown_owner=2, q1=1))

    def test_ordinary_controls(self):
        self.assertEqual(self.report['sqlite'],
                         {str((n, k, (63,)*3)):64 for n in (0, 2) for k in (0, 2)})
        data = json.loads((s.HERE/'score243c.json').read_bytes())['results']
        for arm in s.ARMS:
            stats = data['actual']['strata']
            self.assertEqual(stats['all'][arm]['excluded'], 72)
            self.assertEqual(stats['direct_info'][arm]['false_q1'], 24)
            self.assertEqual(data['unknown']['strata']['all'][arm]['ambiguous'], 192)


if __name__ == '__main__':
    unittest.main()
