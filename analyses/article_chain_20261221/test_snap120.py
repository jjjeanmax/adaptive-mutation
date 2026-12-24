from copy import deepcopy
import unittest

import snap120 as z
from phase_return_snapshot import Snapshot, validate_part


M=z.MS
SLOTS=[[[n*M,200] for n in (30,130,230,330)],[[350*M,200]]]
CLEAR=[[False,False],[False,False]]


def frame(t,drop=CLEAR):
    return z.make(SLOTS,t*50*M,drop)['ten']


def step(obj,t,message):
    return obj.apply(('a','b'),t,message,3,'observed',t==11)


class Snap(unittest.TestCase):
    def test_strict_cut(self):
        self.assertEqual(z.source(SLOTS[0],130*M)['count'],1)
        self.assertEqual(z.source(SLOTS[0],130*M+1)['count'],2)
        self.assertIsNone(validate_part(dict(count=1,tail=[[10,200]]),10))

    def test_omission_then_resume(self):
        obj=Snapshot(10*M)
        for t in range(4,10):
            step(obj,t,frame(t))
        self.assertEqual(step(obj,10,frame(10,[[True,False],[False,False]])),3)
        self.assertEqual(step(obj,11,frame(11)),0)
        self.assertFalse(obj.entries)

    def test_both_required(self):
        obj=Snapshot(10*M)
        for t in range(4,12):
            self.assertEqual(step(obj,t,frame(t,[[t%2==1,t%2==0],[False,False]])),3)

    def test_parts_swapped(self):
        obj=Snapshot(10*M)
        for t in range(4,12):
            p=deepcopy(frame(t))
            p['parts'].reverse()
            q=step(obj,t,p)
            self.assertEqual(q,z.audit_row(frame(t),t*50*M,10,3,True))
        self.assertEqual(q,0)

    def test_bad_overlap(self):
        for policy in ('stale','count','modified'):
            obj=Snapshot(10*M)
            for t in range(4,10):
                step(obj,t,frame(t))
            bad=deepcopy(frame(10))
            if policy=='modified':
                bad['parts'][0]['tail'][-1][-1]=201
            elif policy=='stale':
                bad['until']-=1
            else:
                bad['parts'][0]['count']-=1
            self.assertEqual(step(obj,10,bad),3)
            self.assertEqual(step(obj,11,frame(11)),3)

    def test_skipped_history_check(self):
        old=validate_part(dict(count=1,tail=[[3,200]]),4)
        self.assertIsNone(validate_part(dict(count=4,tail=[[2,200],[5,200],[6,200],[7,200]]),8,old))
        self.assertIsNone(validate_part(dict(count=6,tail=[[3,200],[5,200],[6,200],[7,200]]),8,old))
        self.assertIsNotNone(validate_part(dict(count=6,tail=[[4,200],[5,200],[6,200],[7,200]]),8,old))


if __name__=='__main__':
    unittest.main()
