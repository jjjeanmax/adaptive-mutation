import unittest

from matched93 import keys, compare
from corrections93 import mistakes


def event(a,b,key):
    return dict(occurred_s=a,received_s=b,method='GET',status=200,target='site',
                path=key,source='http')


class Pairs(unittest.TestCase):
    def test_correction_vs_masking_and_right_edge(self):
        record = {'a':('nominal',[0,200000000],[0,2])}
        log = [[1,6,6,6] for _ in range(477)]
        log[4] = [1,0,2,6]
        log[8] = [1,0,2,2]
        log[-1] = [1,0,2,2]
        out = mistakes(record,{'a':log})
        self.assertEqual(out['density']['totals']['corrected'],2)
        self.assertEqual(out['density']['intervals'],1)
        self.assertEqual(out['density']['totals']['repeated_first200'],1)
        c = out['recurrence']['totals']
        self.assertEqual((c['corrected'],c['late'],c['unknown']),(1,1,1))

    def test_strict_cut_and_transition(self):
        a,b = event(.01,.19,'old'),event(.12,.13,'x')
        self.assertIsNone(keys([a,b],[0,100000000],'clean')[0])
        self.assertEqual(keys([a,b],[0],'clean')[0],('site','old',200))
        self.assertIsNone(keys([event(.19,.20,'same')],[0],'clean')[0])
        self.assertEqual(keys([event(.2,.21,'same')],[0,200000000],'clean')[1],
                         ('site','same',200))

    def test_global_loss_positions(self):
        seq = [dict(source='flow',received_s=i*.01) for i in range(9)]
        seq.append(event(.1,.11,'obj'))
        self.assertIsNone(keys(seq,[0],'loss')[0])
        self.assertIsNotNone(keys(seq,[0],'clean')[0])

    def test_paired_sides(self):
        g = {0:[('a',1,False,True,[0,1,6]),('b',2,True,True,[0,0,0])],
             3:[('c',1,False,True,[3,3,3]),('c',2,False,False,[3,3,3])]}
        v = compare({'group':g},3,False)
        self.assertEqual(v['pairs'],2)
        self.assertEqual(v['outcomes']['support']['both'],1)
        self.assertEqual(v['outcomes']['density']['both'],0)
        self.assertEqual(v['outcomes']['recurrence']['routine_unknown'],1)
        self.assertEqual(v['outcomes']['recurrence']['active_late'],1)
        v = compare({'group':g},3,True)
        self.assertEqual(v['pairs'],1)
        self.assertEqual(v['outcomes']['recurrence']['both'],1)
