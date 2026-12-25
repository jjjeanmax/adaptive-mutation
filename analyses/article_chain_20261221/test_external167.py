"""Only fabricated identifiers and timestamps, no network access."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import external167 as e


def row(t, m, sig='s', label=0, host='a', port='p'):
    a = [''] * 48
    a[:2] = str(t), '2022-' + str(m) + '-01'
    a[3], a[5], a[6], a[9], a[10], a[12] = sig, '2', 'protocol', host, port, str(label)
    return a


class TestArchive(unittest.TestCase):
    def test_strict_separation(self):
        rows = [row(1, 10), row(2, 10, 'b', 1), row(3, 11, 's', 1),
                row(3, 11, 'b', 1), row(4, 11, 'c', 1), row(5, 12)]
        data = e.audit(rows)
        oct_data = data['months']['2022-10']
        self.assertEqual(oct_data['without_signature']['disjoint_pairs'], 1)
        self.assertEqual(oct_data['with_signature']['disjoint_pairs'], 0)
        self.assertEqual(data['signature_oct_to_nov'], dict(
            unseen_or_mixed=1, important_unseen_or_mixed=1, same=1, opposite=1, important_correct=1))

    def test_ambiguity_and_multihost(self):
        r = e.audit([row(1, 10), row(2, 10, label=1, host='-1'),
                     row(3, 11), row(4, 12)])
        self.assertEqual(r['signature_oct_to_nov']['unseen_or_mixed'], 1)
        m = r['months']['2022-10']
        self.assertEqual(m['totals']['important_multiple_hosts'], 1)
        self.assertEqual(m['one_host_port']['mixed_keys'], 0)
        self.assertEqual(m['signature_only']['mixed_keys'], 1)

    def test_truncation_or_corruption(self):
        for rows in ([row(1, 10), row(2, 11)], [row(2, 10), row(1, 11), row(3, 12)],
                     [row(1, 10, label=2), row(2, 11), row(3, 12)],
                     [row(1, 10), row(2, 12)], [[]]):
            with self.assertRaises(ValueError):
                e.audit(rows)

    def test_pin(self):
        with TemporaryDirectory() as d:
            p = Path(d) / 'test'
            p.write_bytes(b'zzz')
            with self.assertRaises(ValueError):
                e.prefix(p)

    def test_pair_counts(self):
        self.assertEqual(e.pair_summary({'a': [12, 4], 'b': [2, 5], 'c': [0, 7]}),
                         dict(keys=3, mixed_keys=2, important_with_other=9,
                              irrelevant_with_other=14, disjoint_pairs=6))
