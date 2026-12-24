from unittest import TestCase
from style_check import words, compare, index


class Phrases(TestCase):
    def test_wraps(self):
        self.assertEqual(words('Наблюде-\nние, по\u00ad ле 24.'),['наблюдение','поле'])

    def test_first_location(self):
        a,b = index(['один два','три один два три'],3),index(['два','один два три'],3)
        self.assertEqual(compare(a,b),{(1,2):1})
        self.assertEqual(compare(a,index(['три три три'],3)),{})

    def test_incomplete(self):
        with self.assertRaises(ValueError):
            index(['три слова здесь'])
