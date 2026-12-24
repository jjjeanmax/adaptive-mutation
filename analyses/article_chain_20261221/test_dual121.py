from copy import deepcopy
import unittest
import fit121 as f
import phase_dual as d

IDS=('one','job')
E=dict(source='http',occurred_s=.18,received_s=.19,status=200,method='GET')
SLOTS=[[[k*d.MS,200] for k in (64,112,151,186,191)],[[183*d.MS,401]]]


def packet(tick):
    return f.snapshot(SLOTS,tick*d.STEP,[False]*2)


class Evidence(unittest.TestCase):
    def test_strict_bound(self):
        obj=d.Evidence()
        with self.assertRaises(ValueError):
            obj.cut(IDS,4,[dict(E,received_s=.2)],packet(4),False)
        x=obj.cut(IDS,4,[E],packet(4),True)
        self.assertEqual(len(x),d.WIDTH)
        self.assertEqual(x[0],20)
        self.assertEqual(packet(4)['parts'][0]['count'],4)
        self.assertFalse(obj.state)

    def test_swap_and_shift(self):
        a,b=d.Evidence(),d.Evidence()
        for i in range(4,7):
            p=packet(i)
            other=deepcopy(p)
            other['parts'].reverse()
            self.assertEqual(a.cut(IDS,i,[E] if i==4 else [],p,i==6),
                             b.cut(('another','job'),i,[dict(E,bytes=123)] if i==4 else [],other,i==6))
        self.assertFalse(a.state or b.state)

    def test_missed_part_then_repair(self):
        p=packet(4)
        p['parts'][1]=None
        obj=d.Evidence()
        self.assertIsNone(obj.cut(IDS,4,[E],p,False))
        self.assertIsNotNone(obj.cut(IDS,5,[],packet(5),True))

    def test_invalid_overlap_and_expired(self):
        obj=d.Evidence()
        obj.cut(IDS,4,[E],packet(4),False)
        bad=deepcopy(packet(5))
        bad['parts'][0]['tail'][0][1]=403
        self.assertIsNone(obj.cut(IDS,5,[],bad,False))
        self.assertIsNone(obj.cut(IDS,6,[],packet(6),True))
        self.assertIsNone(obj.cut(IDS,4,[],packet(4),True))

    def test_different_scopes_and_loss(self):
        obj=d.Evidence()
        obj.cut(IDS,4,[E],packet(4),False)
        self.assertIsNone(obj.cut(('one','other'),4,[],packet(4),True))
        self.assertIsNone(obj.cut(IDS,5,[],packet(5),False,False))
        self.assertIsNone(obj.cut(IDS,6,[],packet(6),True))

    def test_actions(self):
        self.assertEqual(d.combine((),3),(6,3,3))
        self.assertEqual(d.combine([.9,.1,0,0,0,0],1),(0,0,1))
        self.assertEqual(d.combine([.9,.1,0,0,0,0],5),(0,0,6))
        self.assertEqual(d.combine([.8,.2,0,0,0,0],1),(0,1,1))
        self.assertEqual(d.combine([.1,.7,.2,0,0,0],4),(6,6,6))


if __name__=='__main__':
    unittest.main()
