"""Small independent examples. No recording or access to the sealed series."""
import json
import unittest

import capture269c as c
from score269c import verify


def example(mode='clean', left='committed', right='rollback', repeat=0):
    pair = c.trial((left, right, mode, 1, repeat))
    return json.loads(json.dumps(pair))


class TestReceiver(unittest.TestCase):
    def test_duplicate_and_retry(self):
        pair = example()
        self.assertEqual(pair['truth'], [[1, 7, 1, 5625216]])
        first, second = verify(pair)
        self.assertEqual((first[1], second[1]), ('committed', 'rollback'))
        self.assertEqual((first[3]['q0_added'], second[3]['q0_added']), (0, 1))

    def test_recovery_and_failed_reply(self):
        pair = example(left='restored', right='ack_lost', repeat=1)
        self.assertEqual(pair['truth'], [[1, 7, 2, 5625216], [2, 7, 2, 5625216]])
        first, second = verify(pair)
        self.assertEqual((first[1], second[1]), ('restored', 'ack_lost'))
        self.assertEqual((first[3]['q0_out'], second[3]['q0_out']), (1, 1))

    def test_imperfect_sources(self):
        for mode, expected in (('foreign', 'foreign'), ('late', 'unknown'),
                               ('incomplete', 'unknown'), ('revision', 'unknown')):
            for _, status, _, counts in verify(example(mode)):
                self.assertEqual(status, expected)
                self.assertEqual(counts['unknown'], 1)
        for _, _, _, counts in verify(example('coherent_error')):
            self.assertEqual(counts['wrong'], 1)

    def test_independent_mutations_rejected(self):
        pair = example()
        pair['truth'][0][-1] += 1
        with self.assertRaises(ValueError):
            verify(pair)
        pair = example()
        pair['observations'][0]['answer'][0] = 'rollback'
        with self.assertRaises(ValueError):
            verify(pair)
        pair = example('late')
        row = pair['observations'][0]
        row['late'][-1] = row['cut'] - 1
        with self.assertRaises(ValueError):
            verify(pair)
