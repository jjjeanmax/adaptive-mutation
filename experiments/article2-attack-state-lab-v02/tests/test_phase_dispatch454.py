from dataclasses import replace
from itertools import product
from unittest import TestCase

from phase_channel454 import Origin, Watcher, ALL
from phase_dispatch454 import Dispatch, Early
from phase_explicit_gap447 import ReturnVotes


def setup():
    model = ReturnVotes([((),'G',0),((('G',200),),'C',3),
                         ((('G',200),('C',401)),'O',2), (((None,200),),'C',0)],
                        lambda h,op:(1,)*4)
    return Dispatch(model)


class CompiledTests(TestCase):
    def test_equivalent(self):
        table = setup()
        self.assertEqual(len(table.rows),3)
        for bits in product(range(4),repeat=5):
            src = Origin()
            left = Early(src.channel, table)
            right = Watcher(src.channel, table.model)
            for i,b in enumerate(bits):
                frame = src.begin('GCOCG'[i])
                delivered = None if b==0 else frame
                self.assertEqual(left.issue(delivered),right.issue(delivered))
                code = (401 if i==1 else 200) if b!=3 else None
                src.complete(frame,code)
                for w in (left,right):
                    w.observe(delivered,code if b==1 else None)
                self.assertEqual(left.known,right.known)
                self.assertEqual(left.failed,right.failed)

    def test_before_unknown_and_after(self):
        table = setup()
        src = Origin()
        w = Early(src.channel,table)
        for i,k in enumerate('GCOH'):
            x = src.begin(k)
            w.issue(x)
            src.complete(x,401 if i==1 else 200)
        self.assertEqual(w.fast,3)
        with self.assertRaises(TypeError):
            table.rows[()]['G']=ALL

    def test_conflict(self):
        src = Origin()
        w = Early(src.channel,setup())
        x = src.begin('G')
        w.issue(x)
        w.observe(x,401)
        src.complete(x,200)
        self.assertEqual(w.issue(src.begin('C')),ALL)
        self.assertTrue(w.failed)

    def test_equivalent_but_invalid_number(self):
        src = Origin()
        w = Early(src.channel,setup())
        x = replace(src.begin('C'),index=1,tail=(('G',200.0),))
        self.assertEqual(w.issue(x),ALL)
        self.assertTrue(w.failed)
        self.assertEqual(w.fast,0)
