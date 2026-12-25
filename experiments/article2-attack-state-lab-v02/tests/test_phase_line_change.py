"""Only equality of adjacent types is visible on the trusted extra channel."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from phase_line_change import ChangeSupport
from phase_line_size import ALL, Line


class ChangeTest(unittest.TestCase):
    def setUp(self):
        self.rows = (Line(1,2,14),Line(2,3,7),Line(8,8,7))
        self.known = (True,False)
        self.model = ChangeSupport('schema', [
            (self.rows,10,self.known,3),(self.rows,10,(False,False),0)])
        self.ok = dict(complete=True,schema='schema')

    def test_change_separates_same_reading(self):
        for bits,mask in ((self.known,8),((False,False),1),(None,9),((True,True),ALL)):
            self.assertEqual(self.model.predict(self.rows,10,bits,**self.ok).phases,mask)

    def test_incomplete_or_wrong_format(self):
        for state in (dict(self.ok,complete=False),dict(self.ok,schema='other')):
            for bits in (self.known,None):
                self.assertEqual(self.model.predict(self.rows,10,bits,**state).phases,ALL)
        self.assertEqual(self.model.predict(self.rows,8,self.known,**self.ok).phases,ALL)

    def test_bits_only_independent_of_size(self):
        rows = (self.rows[0]._replace(size=1),*self.rows[1:])
        self.assertEqual(self.model.predict(rows,10,self.known,bits_only=True,**self.ok).phases,8)
        self.assertEqual(self.model.predict(rows,10,self.known,**self.ok).phases,ALL)
        self.assertEqual(self.model.predict(rows,10,None,bits_only=True,**self.ok).phases,ALL)

    def test_changes_required_between_lines_only(self):
        for bad in ((1,False),(),(False,),(True,False,False),[True,False]):
            self.assertEqual(self.model.predict(self.rows,10,bad,**self.ok).phases,ALL)
            with self.assertRaises(ValueError):
                ChangeSupport('schema',[(self.rows,10,bad,0)])
        one = ChangeSupport('schema',[(self.rows[:1],10,(),1)])
        self.assertEqual(one.predict(self.rows[:1],10,(),**self.ok).phases,2)


if __name__=='__main__':
    unittest.main()
