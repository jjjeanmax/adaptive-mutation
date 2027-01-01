import unittest

from phase_early_assignment437 import Binding
from phase_read_path437 import Generation, Read, SOURCE, COPY, EITHER, path


class ReadPath(unittest.TestCase):
    def setUp(self):
        self.b = Binding(3,4,5,6,7,8,'D')
        self.s = Generation(1,9)
        self.c = Generation(1,8)
        self.r = Read({((),'D'):4},(),self.b,self.s,self.c)

    def test_revision_collision(self):
        self.assertEqual(path(self.s,Generation(3,9)),SOURCE)
        self.assertEqual(path(Generation(3,9),Generation(3,9)),COPY)

    def test_no_assumption(self):
        self.assertEqual(self.r.initial,SOURCE)
        self.assertEqual(self.r.possibilities(),EITHER)
        self.assertEqual(self.r.possibilities(True),SOURCE)

    def test_neighbor_refreshed(self):
        self.assertEqual(self.r.close(self.b,self.s,self.s),(COPY,None))
        self.assertEqual(self.r.close(self.b,self.s,self.c),(EITHER,None))

    def test_late_write(self):
        r = Read({((),'D'):4},(),self.b,self.s,self.s)
        self.assertEqual(r.close(self.b,Generation(2,9),self.s),(SOURCE,4))

    def test_missing(self):
        for other in (None,Generation(True,8),Generation(0,9),Generation(2,0),(1,9)):
            self.assertEqual(path(other,self.s),EITHER)
            self.assertEqual(path(self.s,other),EITHER)

    def test_cancel_or_changed(self):
        self.assertEqual(self.r.close(None,self.s,self.c),(EITHER,None))
        r = Read({},(),self.b,self.s,self.c)
        self.assertEqual(r.close(self.b._replace(generation=6),self.s,self.c),(EITHER,None))

    def test_unseen(self):
        r = Read({},(),self.b,None,None)
        self.assertEqual(r.close(self.b,self.s,self.c),(SOURCE,63))
