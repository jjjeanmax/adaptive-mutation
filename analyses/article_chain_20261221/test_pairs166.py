"""Input transformations and combinatorial upper bounds."""
import unittest
from copy import deepcopy
import pairs166 as p


def entry(t, size=598):
    return dict(occurred_ns=t-1, received_ns=t, bytes=size)


def sample():
    return dict(session='sample000000', until_ns=p.LIMIT+20,
                tasks=[dict(task='task00000001', complete=True,
                            events=[entry(300), entry(700), entry(p.LIMIT)]),
                       dict(task='task00000002', complete=True,
                            events=[entry(50, 295), entry(301), entry(701)])])


class TestPairs(unittest.TestCase):
    def test_isolation_and_aliases(self):
        msg = sample()
        initial = deepcopy(msg)
        for mode in p.MODES:
            packet, origins = p.variant(msg, mode)
            self.assertEqual(len(origins), 2)
            self.assertEqual(set(origins.values()), {r['task'] for r in msg['tasks']})
            p.pilot132.validate(packet)
            if mode == 'rename':
                self.assertNotEqual(msg['session'], packet['session'])
                self.assertFalse(set(origins.values()) & set(origins))
            if mode == 'reverse':
                self.assertEqual(packet['tasks'], msg['tasks'][::-1])
            self.assertEqual(initial, msg)

    def test_strict_cut_and_paired_swap(self):
        msg = sample()
        tail, _ = p.variant(msg, 'tail2')
        a, b = [v['events'] for v in tail['tasks']]
        self.assertEqual(a, [entry(300), entry(700)])
        self.assertEqual(b, [entry(301), entry(701)])
        swap, _ = p.variant(msg, 'swap_tail2')
        self.assertEqual([x['events'] for x in swap['tasks']], [b, a])
        clone, _ = p.variant(msg, 'clone_tail2')
        self.assertEqual([x['events'] for x in clone['tasks']], [a, a])

    def test_global_collisions_differ_from_within_pairs(self):
        a, b = [entry(20)], [entry(90_000_000)]
        result = p.signatures([(a,b),(b,a),(a,a)], 50)
        self.assertEqual(result, dict(within=1, mixed_pairs=3, correct_bound=3))
        self.assertEqual(p.signatures([(a,b)]*2, 50)['correct_bound'], 4)
        self.assertEqual(p.signatures([(a,b)]*2, 100)['correct_bound'], 2)

    def test_both_clocks_and_sizes_are_distinct(self):
        a = entry(51_000_000)
        for b in (dict(a, occurred_ns=1), dict(a, received_ns=101_000_000),
                  dict(a, bytes=295)):
            self.assertEqual(p.signatures([([a],[b])], 50)['within'], 0)

    def test_reject_unknown_mode(self):
        with self.assertRaises(ValueError):
            p.variant(sample(), 'use_outcome')
