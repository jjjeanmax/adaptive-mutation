import unittest

from phase_handoff469 import Machine
from phase_pending467b import build
from phase_revision470b import Revision


class OneStep(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = [[('O',200,2),('D',200,3),('R',200,5)]]*8
        paths += [[('O',409,2),('D',200,1),('R',200,0)]]
        cls.table = Machine(build(paths)[0])

    def test_require_evidence(self):
        for mode in ('check','notice','both'):
            for flag in (True,False):
                for code in (None,200):
                    for vote in (None,401,200,409):
                        x = Revision(self.table,mode)
                        self.assertEqual(x.begin('O'),4)
                        x.finish(code,hint=vote,notice=flag)
                        use = (code is None and (flag or mode=='check')
                               and (vote==409 or mode=='notice'))
                        self.assertEqual(x.candidate is not None,use)
                        base = self.table.start(x.origin.export())
                        expected = base.begin('D')
                        if use:
                            revised = self.table.start(x.candidate.export()).begin('D')
                            if revised==2:
                                expected = revised
                        self.assertEqual(x.begin('D'),expected)
                        self.assertIsNone(x.candidate)
                        x.finish(200)
                        base.finish(200)
                        self.assertEqual(x.origin.export(),base.export())
                        self.assertEqual(x.begin('R'),base.begin('R'))

    def test_exclude_routine(self):
        table = Machine(build([[('O',409,0),('D',200,1)]])[0])
        x = Revision(table)
        self.assertEqual(x.begin('O'),1)
        x.finish(None,hint=409,notice=True)
        self.assertIsNone(x.candidate)

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            Revision(self.table,'?')
        x = Revision(self.table)
        with self.assertRaises(ValueError):
            x.finish(None)
        x.begin('O')
        with self.assertRaises(ValueError):
            x.begin('G')
        with self.assertRaises(ValueError):
            x.finish(None,notice=1)
        with self.assertRaises(ValueError):
            x.finish(None,hint=500)
        x.finish(None)
        with self.assertRaises(ValueError):
            x.begin('?')
