import unittest

from phase_publication_window import Publication, Notice, notices


def emit(t, name, patch=1, owner="team"):
    return Publication(t, owner, name, (1, 0, patch))


class TestWindow(unittest.TestCase):
    def score(self, rows, **kw):
        return list(notices(sorted(rows), **kw))

    def test_only_prior(self):
        rows = [emit(1, x) for x in "abc"] + [emit(2,"d")]
        self.assertEqual(self.score(rows), [Notice(*([False]*5))]*3 +
                         [Notice(False,True,False,True,False)])

    def test_distinct_and_local(self):
        rows = [emit(0,"a"),emit(1,"a",2),emit(1,"b",owner="other"),emit(2,"c")]
        self.assertFalse(self.score(rows)[-1].diverse)
        self.assertTrue(self.score(rows)[2].repeat)

    def test_clock(self):
        rows = [emit(0,"a"),emit(0,"b"),emit(600000,"d",2)]
        self.assertTrue(self.score(rows)[-1].mixed)
        self.assertFalse(self.score(rows,lag=600000)[-1].mixed)
        rows[-1]=emit(600001,"d",2)
        self.assertFalse(self.score(rows)[-1].mixed)

    def test_prior_version(self):
        rows = [emit(0,"a"),emit(0,"c"),emit(700000,"a",2),
                emit(700001,"b"),emit(700002,"c",2)]
        self.assertTrue(self.score(rows)[-1].bump)
        self.assertFalse(self.score(rows,drop=0)[-1].bump)
        self.assertFalse(self.score(rows+[emit(0,"c",4)])[-1].bump)
        self.assertFalse(self.score(rows+[emit(0,"a",4)])[-1].bump)

    def test_visibility(self):
        rows=[emit(0,"a"),emit(1,"b"),emit(2,"c",3)]
        self.assertEqual(self.score(rows)[-1],Notice(False,True,True,False,False))
        for kw in [dict(lag=1),dict(drop=0),dict(drop=1)]:
            self.assertFalse(self.score(rows,**kw)[-1].diverse)
        self.assertTrue(self.score(rows,drop=2)[-1].mixed)

    def test_two_signals(self):
        rows=[emit(j,x) for j,x in enumerate("abdc")]+[emit(4,"e",3),emit(5,"c")]
        self.assertEqual(self.score(rows)[-1],Notice(True,True,True,True,False))
        self.assertEqual(self.score(rows)[:-1], self.score(rows[:-1]))

    def test_invalid(self):
        for rows in ([emit(0,"x")]*2,[emit(2,"a"),emit(1,"a")],
                     [emit(1,"a",True)], [emit(-1,"x")], [emit(0,"")]):
            with self.assertRaises(ValueError):
                list(notices(rows))
        for bad in (True,4,-1):
            with self.assertRaises(ValueError):
                self.score([],drop=bad)
