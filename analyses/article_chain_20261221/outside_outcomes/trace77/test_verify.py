import unittest

from verify import audit, prefix


class EventLink(unittest.TestCase):
    def test_equal_times_and_progress(self):
        x = (2, False)
        frames = [(1, [('a', None), ('b', None), ('c', None)]),
                  (2, [('a', x), ('a', x), ('b', x), ('b', None), ('c', x)]),
                  (3, [('c', x)])]
        self.assertEqual([r[-1] for r in prefix(frames)], [
            'simultaneous_duplicates', 'simultaneous_duplicates',
            'simultaneous_start', 'candidate', 'prior_reply'])
        self.assertEqual(sorted(prefix(frames)),
                         sorted(prefix([(n, list(reversed(v))) for n, v in frames])))

    def test_future_only_changes_retrospective_selection(self):
        rows = {1:[('a', None)], 2:[('a', (4, None))], 3:[('a', None)]}
        stats = audit(rows, {})
        self.assertEqual(stats['candidate'], 1)
        self.assertEqual(stats['subsequent_repeat'], 1)
        self.assertEqual(stats['eligible'], 0)

    def test_indistinguishable_pair_and_missing_flag(self):
        items = [(1, (4, None)), (2, (4, None)), (3, (4, False)), (4, (5, True))]
        rows = {1: [(k, None) for k, _ in items], 2: items}
        index = {(k, 1, 2):[v] for k, v in items}
        stats = audit(rows, index)
        self.assertEqual((stats['pairs'], stats['detected'], stats['size']), (6, 5, 3))
        self.assertEqual(stats['missing_error_as_only_difference'], 2)
        self.assertEqual(stats['singleton_features'], 2)
        index[1,1,2] = [(4,True)]
        stats = audit(rows, index)
        self.assertEqual((stats['flag_mismatch'], stats['eligible'], stats['pairs']), (1, 3, 3))
