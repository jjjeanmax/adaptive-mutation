import unittest

from phase_request_resolution import Resolution, Stream


class ResolutionTest(unittest.TestCase):
    def predict(self, a, b):
        s = Resolution(a, b).stream()
        s.issue(0, 'GET', 'G')
        s.finish(200)
        return s.issue(1, 'GET', 'C')

    def test_longer_pure_history(self):
        positive = [('D', 200, 1), ('C', 200, 2)]
        negative = [('O', 200, 0), ('C', 200, 0)]
        a = [positive]*6+[negative]*6
        self.assertEqual(self.predict(a, a), (5, 4))
        self.assertEqual(self.predict([positive]*12, [negative]*12), (5, 5))
        self.assertEqual(self.predict([positive]*11, [negative]*12+[positive]), (5, 5))

    def test_rare_exact_answer_is_preserved(self):
        positive = [('D', 200, 1), ('C', 200, 2)]
        negative = [('O', 200, 0), ('C', 200, 0)]
        rare = [('G', 200, 0), ('C', 200, 0)]
        a = [positive]*6+[negative]*6+[rare]
        self.assertEqual(self.predict(a, a), (5, 5))

    def test_protect_exact_dissent_within_a_longer_coarse_pattern(self):
        pos = [('D',200,1), ('G',400,1), ('C',200,2)]
        rare = [('O',200,0), ('G',200,0), ('C',200,0)]
        a = [pos]*6 + [rare]
        model = Resolution(a, a)
        s = model.stream()
        for i in range(2):
            s.issue(i, 'GET', 'G')
            s.finish(200)
        self.assertEqual(s.issue(2, 'GET', 'C'), (5, 5))

    def test_no_change_without_strict_depth_improvement(self):
        a = [[('D',200,0), ('G',200,1), ('C',200,2)]]*6
        b = [[('O',200,0), ('G',200,0), ('C',200,0)]]*6
        self.assertEqual(self.predict(a, b), (5, 5))

    def test_control_and_rejected_inputs(self):
        a = [[('D',200,0), ('G',200,1), ('C',200,2)]]*6
        b = [[('O',200,0), ('G',200,0), ('C',200,0)]]*6
        model = Resolution(a, b)
        base = Stream(model._boundary)
        s = model.stream()
        with self.assertRaises(ValueError):
            s.finish(200)
        for i in (0, 3, 5, 6, 8, 50):
            self.assertEqual(s.issue(i, 'GET', None)[0], base.issue(i, 'GET', None))
            with self.assertRaises(ValueError):
                s.issue(i, 'GET', 'G')
            with self.assertRaises(ValueError):
                s.finish(600)
            s.finish(200)
            base.finish(200)
        with self.assertRaises(ValueError):
            s.issue(50, 'GET', 'G')
