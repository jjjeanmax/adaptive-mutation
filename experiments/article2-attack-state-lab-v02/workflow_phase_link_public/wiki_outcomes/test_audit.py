import unittest

from .audit import DAY, TRAIN_END, TEST_START, TEST_END, assess, grade, history, target


class TestAudit(unittest.TestCase):
    def test_strict_history(self):
        self.assertEqual(history(10, [10, 11], [8, 10], 0), (0, 0))
        self.assertEqual(history(10, [8, 10], [4, 8], 0), (1, 1))
        self.assertEqual(history(10, [8, 10], [4, 8], 2), (0, 0))

    def test_open_horizon(self):
        self.assertEqual(target(10, [10], [10, 10 + DAY], 0), 0)
        self.assertEqual(target(10, [10], [10 + DAY - 1], 0), 1)
        self.assertEqual(target(10, [10], [], 0), 0)

    def test_new_removal_ends_the_window(self):
        self.assertEqual(target(10, [10, 20], [20, 21], 0), 0)
        self.assertEqual(target(20, [10, 20], [20, 21], 0), 1)
        self.assertEqual(target(10, [10, 20], [12, 18], 2), 0)
        self.assertEqual(target(10, [10, 20], [13], 2), 1)

    def test_smoothed_fallback_and_page_weights(self):
        train = [('a', 1, (0, 0), 1)]
        test = [('b', 5, (1, 0), 0), ('b', 6, (1, 0), 0), ('c', 7, (0, 0), 1)]
        arm = grade(train, test)['methods']['joint']
        self.assertEqual(arm['fallback'], 2)
        self.assertEqual(arm['brier'], [1, 3])
        self.assertEqual(arm['leave_one_page_out_range'], [[1, 9], [4, 9]])
        self.assertIsNone(grade(train, [])['methods']['joint']['brier'])

    def test_split_and_unseen_pages(self):
        data = [('a', TRAIN_END-1, 'delete', True), ('a', TRAIN_END, 'save', False),
                ('b', TRAIN_END, 'delete', False), ('b', TEST_START, 'delete', True),
                ('c', TEST_START+1, 'delete', True), ('b', TEST_START+5, 'delete', False),
                ('b', TEST_START+6, 'save', False), ('d', TEST_END, 'delete', True),
                ('d', TEST_END+DAY, 'save', False)]
        report, labels = assess(data[::-1], 0)
        self.assertEqual(report['train_observed'], 1)
        self.assertEqual(report['test']['n'], 2)
        self.assertEqual(report['test']['observed'], 0)
        self.assertEqual(report['test_windows_with_site_save'], 2)
        self.assertEqual(report['unseen_before_test']['n'], 1)
        self.assertEqual(labels['b', TEST_START], 0)
        with self.assertRaises(ValueError):
            assess(data[:-1], 0)
