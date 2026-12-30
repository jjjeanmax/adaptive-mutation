import unittest
from .task_selection_fast import FirstUse, Table, Program
from .test_task_selection import POLICY, FRAME


def rule(swap=False):
    return Program(POLICY,((1,0),(-1,0)),
                   FRAME.arguments[::-1] if swap else FRAME.arguments,((-2,-1),(0,0),(1,2)))


class PreparedTests(unittest.TestCase):
    def test_mask_and_revision(self):
        p=rule()
        t=Table(p)
        self.assertEqual(t.masks,(4,2,2))
        key=object()
        for prog,cell,ctx,expected in [(p,0,1,4),(p,1,None,3),(p,0,0,1),(rule(True),0,1,2),
                                      (p,True,0,63),(p,3,None,63),(p,1,True,63)]:
            for tab in (t,None):
                f=FirstUse(key,tab)
                f.submit(key,prog,cell,ctx)
                self.assertEqual(f.mask,expected)
                with self.assertRaises(ValueError):
                    f.submit(key,prog,cell,ctx)

    def test_wrong_job(self):
        p=rule()
        f=FirstUse(object(),Table(p))
        f.submit(object(),p,2,0)
        self.assertEqual(f.mask,63)
        with self.assertRaises(ValueError):
            Program(POLICY,p.lines,p.arguments,((1,5),(5,7)))
        with self.assertRaises(ValueError):
            Program(POLICY,p.lines,list(p.arguments),((1,5),))
