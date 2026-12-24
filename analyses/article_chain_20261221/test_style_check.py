from unittest import TestCase
import xml.etree.ElementTree as ET
from style_check import words, compare, index, W, paragraph_text, audit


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

    def test_explicit_breaks_preserve_word_boundaries_across_runs(self):
        for marker in ('br', 'tab', 'cr', 'ptab', 'noBreakHyphen'):
            p = ET.fromstring(f'<p xmlns="{W[1:-1]}"><r><t>сте</t></r><r><t>пени</t>'
                              f'<{marker}/><t>кандидата</t></r></p>')
            self.assertEqual(words(paragraph_text(p)), ['степени','кандидата'])

    def test_invalid_window(self):
        for bad in (0,-1,True,1.5):
            with self.assertRaises(ValueError):
                audit(None,[],[],bad)
