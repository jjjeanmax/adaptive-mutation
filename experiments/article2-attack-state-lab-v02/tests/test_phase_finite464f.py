import unittest

from phase_finite464f import Reader,compile_table,_grid,OPS
from phase_preflight464e import Observer,Emissions
from phase_balance464d import Segment


class TestFinite(unittest.TestCase):
    def setUp(self):
        self.lines=[[('O',200,0),('C',200,0)],[('O',401,2),('C',200,3)]]
        self.table=compile_table(self.lines)

    def test_blind_until_completion(self):
        for code,expected in [(401,8),(200,1),(None,9),(404,9)]:
            x=Reader(self.table)
            y=Observer(Emissions(Segment(self.lines),self.lines))
            for op,c,answer in [('O',code,5),('C',200,expected)]:
                self.assertEqual(x.begin(op),answer)
                self.assertEqual(y.begin(op)[0],answer)
                x.finish(c)
                y.finish(c)

    def test_independent_readers(self):
        left,right=Reader(self.table),Reader(self.table)
        self.assertEqual(left.begin('O'),right.begin('O'))
        left.finish(401)
        right.finish(200)
        self.assertEqual((left.begin('C'),right.begin('C')),(8,1))

    def test_grid(self):
        self.assertEqual(_grid({2:.5,1:.5},1),((1,1),))
        self.assertEqual(_grid({1:.85,2:.15},16),((1,14),(2,2)))
        self.assertEqual(_grid({None:1.0},1),((None,1),))
        with self.assertRaises(ValueError):
            compile_table(self.lines,0)
        with self.assertRaises(ValueError):
            compile_table(self.lines,16,cap=1)

    def test_no_dangling_states(self):
        for row in self.table:
            self.assertEqual(set(row),set(OPS))
            for mask,follow in row.values():
                self.assertIn(None,follow)
                self.assertTrue(0<mask<=63)
                for nxt in follow.values():
                    self.assertTrue(0<=nxt<len(self.table))

    def test_bad_stream(self):
        reader=Reader(self.table)
        with self.assertRaises(ValueError):
            reader.begin('role')
        with self.assertRaises(ValueError):
            reader.finish(401)
        self.assertEqual(reader.begin('X'),63)
        with self.assertRaises(ValueError):
            reader.begin('O')
        with self.assertRaises(ValueError):
            reader.finish(False)
        reader.finish(404)
        self.assertEqual(reader.state,0)


if __name__=='__main__':
    unittest.main()
