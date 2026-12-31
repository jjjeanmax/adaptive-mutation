import unittest

from phase_work_item415 import Assignment, Change, WorkItem


class TestWorkItem(unittest.TestCase):
    def setUp(self):
        self.item = WorkItem()
        self.a = Assignment(0, 'mapping')
        self.b = Assignment(1, 'validation')

    def test_separate_items(self):
        self.item.observe(Change.TAKE, self.a)
        self.assertIsNone(WorkItem().prediction)
        self.assertEqual(self.item.prediction, self.a)

    def test_reassign_then_release(self):
        self.item.observe(Change.TAKE, self.a)
        self.item.observe(Change.TAKE, self.b)
        self.assertEqual(self.item.prediction, self.b)
        self.item.observe(Change.RELEASE)
        self.assertIsNone(self.item.prediction)
        self.item.observe(Change.TAKE, self.a)
        self.assertEqual(self.item.prediction, self.a)

    def test_no_resurrection(self):
        for event in (Change.RELEASE, Change.GAP):
            self.item.observe(Change.TAKE, self.a)
            self.item.observe(event)
            self.item.observe(Change.RENEW, self.a)
            self.assertIsNone(self.item.prediction)

    def test_renewal(self):
        self.item.observe(Change.TAKE, self.b)
        self.item.observe(Change.RENEW, self.b)
        self.assertEqual(self.item.prediction, self.b)
        self.item.observe(Change.RENEW, Assignment(1, 'mapping'))
        self.assertIsNone(self.item.prediction)

    def test_gap_then_reassign(self):
        self.item.observe(Change.TAKE, self.a)
        self.item.observe(Change.GAP)
        self.assertIsNone(self.item.prediction)
        self.item.observe(Change.TAKE, self.b)
        self.assertEqual(self.item.prediction, self.b)

    def test_unknown_change_or_binding(self):
        for change, assignment in [(Change.TAKE, None), ('close', self.a)]:
            self.item.observe(Change.TAKE, self.a)
            with self.assertRaises(ValueError):
                self.item.observe(change, assignment)
            self.assertIsNone(self.item.prediction)

    def test_invalid_key(self):
        for worker in [True, -1, '']:
            with self.assertRaises(ValueError):
                Assignment(worker, 'mapping')
        with self.assertRaises(ValueError):
            Assignment(0, 'unassigned')

    def test_repeated_take(self):
        for _ in range(2):
            self.item.observe(Change.TAKE, self.a)
        self.assertEqual(self.item.prediction, self.a)
