import unittest

from phase_explicit_gap447 import METHODS, ReturnVotes, views


def fallback(past, op):
    return (0, 0, 0, 4)


class TestReturnVotes(unittest.TestCase):
    def setUp(self):
        self.table = ReturnVotes([
            ((("C", 200), ("G", 401)), "O", 2),
            ((("C", 200), ("G", 200)), "O", 1),
            ((("C", 200), (None, 401)), "O", 2),
            ((("C", 200), ("R", 200)), "O", 1),
        ], fallback)

    def test_return_without_kind(self):
        line = (("C", 200),)
        def predict(code):
            return dict(zip(METHODS, self.table.issue(line, line+((None, code),), "O")))
        self.assertEqual(predict(401)["returns"], 4)
        self.assertEqual(predict(200)["returns"], 2)
        self.assertEqual(predict(401)["visible"], 6)
        self.assertEqual(predict(401)["blind"], 6)
        self.assertEqual(predict(401)["exact"], 4)
        self.assertEqual(predict(200)["exact"], 63)
        self.assertEqual(predict(404)["returns"], 63)

    def test_no_inflation(self):
        for h in ((("C", 200), (None, 401), ("C", 200)), ((None, 200),)*3):
            values = list(views(h))
            self.assertEqual(len(values), len(set(values)))

    def test_complete(self):
        h = (("C", 200), ("R", 200))
        self.assertEqual(set(self.table.issue(h, h, "O")), {2})
        self.assertEqual(set(self.table.issue((), (), "C")), {4})

    def test_missing_support_keeps_all(self):
        result = self.table.issue((), ((None, 200),), "R")
        self.assertEqual(set(result[1:]), {63})

    def test_refuse_impossible_history(self):
        for short, past in (((), (("G", 200),)), ((("G", 200),), ((None, 200),)),
                            ((), ((None, None),)), ((), (("Z", 200),)), ((), ((None, 200),)*4)):
            with self.assertRaises(ValueError):
                self.table.issue(short, past, "G")

    def test_no_unknown_operation_added_to_known(self):
        with self.assertRaises(ValueError):
            ReturnVotes([(((None, 200),), "G", 6)], fallback)
        with self.assertRaises(ValueError):
            self.table.issue(((None, 200),), ((None, 200),), "C")
