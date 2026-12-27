import unittest

from phase_request_counter_selection import Counters, UNKNOWN


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.c = Counters(('a','b'))
        self.rows = (('a',(1,2)),('b',(4,8)))

    def test_used_reference(self):
        pick = self.c.choose(self.c.scope,self.rows)
        cells = self.c.take(pick)
        cells[0][1] += 13
        self.assertEqual(self.c.slots[0][(1,2)][1],13)
        self.assertIs(cells[0],pick.cells[0])
        self.assertEqual(cells[1][1],0)
        with self.assertRaises(RuntimeError):
            self.c.take(pick)

    def test_late(self):
        cells = self.c.take(None)
        self.assertEqual(cells[0][0],UNKNOWN)
        late = self.c.choose(self.c.scope,self.rows)
        with self.assertRaises(RuntimeError):
            self.c.take(late)
        self.assertEqual(cells[0][0],UNKNOWN)

    def test_foreign(self):
        other = Counters(self.c.names)
        self.assertIsNone(self.c.choose(other.scope,self.rows))
        self.assertEqual(self.c.take(other.choose(other.scope,self.rows))[1][0],UNKNOWN)

    def test_order_and_data(self):
        for rows in (self.rows[::-1],self.rows[:1],self.rows[:1]*2,
                     (('a',(True,1)),self.rows[1])):
            self.assertIsNone(self.c.choose(self.c.scope,rows))
        with self.assertRaises(ValueError):
            Counters(('a','a'))
