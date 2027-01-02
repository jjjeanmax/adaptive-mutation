from unittest import TestCase
from phase_group477c import Changes,Snapshot


class Groups(TestCase):
    def test_explicit_anchor(self):
        x=Snapshot()
        self.assertIsNone(x.accept('Wait','a','o',True))
        self.assertEqual(x.accept('In Progress','a','o',False),('In Progress',False,False,False))
        self.assertEqual(x.accept('Wait','b','o',True),('Wait',True,True,False))
        self.assertEqual(x.accept('Assigned','a','-',False),('Assigned',False,True,None))
        self.assertEqual(x.accept('In Progress','a','p',False),('In Progress',False,False,False))

    def test_no_update(self):
        x=Changes()
        row=('x',True,False,False)
        with self.assertRaises(ValueError):
            x.predict(row)
        for _ in range(20):
            x.add(row,True)
            x.add(('x',False,False,True),False)
        x.freeze()
        self.assertEqual(x.predict(row),((0,1),(1,1),(21,42),(21,22)))
        self.assertEqual(x.predict(('x',True,False,None))[-1],(21,22))
        with self.assertRaises(ValueError):
            x.add(row,True)
