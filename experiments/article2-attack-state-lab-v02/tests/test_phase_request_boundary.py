import unittest

from phase_request_boundary import Boundary


class RareHistory(unittest.TestCase):
    def predict(self, extra):
        many = [[('R', 200, 1), ('C', 200, 3)]] * 65
        model = Boundary(many+extra, [])
        row = model.stream()
        row.issue('GET', 'G')
        row.finish(200)
        return row.issue('GET', 'C')

    def test_two_agree(self):
        self.assertEqual(self.predict([[('G', 200, 2), ('C', 200, 0)]]*2), (8, 9))

    def test_mismatch(self):
        self.assertEqual(self.predict([[('G', 200, 2), ('C', 200, q)]
                                       for q in (0, 5)]), (8, 8))

    def test_one_long_line_is_not_two(self):
        self.assertEqual(self.predict([[('G', 200, 2), ('C', 200, 0)]*2]), (8, 8))

    def test_unknown_remains_unknown(self):
        self.assertEqual(Boundary([],[]).stream().issue('GET','D'),(63,63))
