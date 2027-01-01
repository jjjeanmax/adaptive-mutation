import unittest

from phase_anchored458 import Anchored, windows
from phase_neighbour455 import WIDTH


class Empty:
    def issue(self, *args):
        return (63,)*6


class Tests(unittest.TestCase):
    def test_rank_one_errors_and_depth(self):
        h = tuple((k,200) for k in 'GDCROX')
        other = h[:-1]+(('H',200),)
        different = (('H',200),('J',200))+h[2:]
        m = Anchored([(h,'O',2),(different,'O',3)],Empty())
        self.assertEqual(m.issue(h,'O')[2:],(4,4,4))
        self.assertEqual(m.issue(other,'O')[2:],(63,4,63))
        # Same suffix of length 4, approximate history of length 6 wins.
        h2 = (('D',200),)+h[1:]
        self.assertEqual(m.issue(h2,'O')[2:],(4,4,4))
        conflict = (('G',200),('D',200),('H',200))+h[3:]
        m = Anchored([(conflict,'O',1),(different,'O',3)],Empty())
        self.assertEqual(m.issue(h,'O')[2:],(8,2,10))

    def test_no_current_substitution_or_previous_code_substitution(self):
        h = (('C',200),)*3
        m = Anchored([(h,'C',3)],Empty())
        self.assertEqual(m.issue(h,'O')[2:],(63,63,63))
        self.assertEqual(m.issue(h[:-1]+(('C',401),),'C')[2:],(63,63,63))
        self.assertEqual(m.issue(h[:-1]+(('D',200),),'C')[3],8)

    def test_short_prefix_is_not_forged(self):
        self.assertEqual(list(windows(())),[()])
        h = (('C',200),)*2
        self.assertEqual(list(windows(h)),[h])
        m = Anchored([(h*3,'C',0),((),'C',4)],Empty())
        self.assertEqual(m.issue(h,'C')[3],63)
        self.assertEqual(m.issue((),'C')[3],16)
        with self.assertRaises(ValueError):
            m.issue(h*WIDTH,'C')
        with self.assertRaises(ValueError):
            m.issue(h,'?')

    def test_equal_counts_and_order(self):
        h = (('R',200),)*4
        data = [(h,'C',0),(h,'C',3)]
        for order in (data,data[::-1]):
            model = Anchored(order,Empty())
            self.assertEqual(model.issue(h,'C')[2:],(9,9,9))
            with self.assertRaises(TypeError):
                model.table[h,'C'] = (1,)*6
