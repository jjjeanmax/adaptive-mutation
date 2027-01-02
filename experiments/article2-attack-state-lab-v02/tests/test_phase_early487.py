import io
import unittest

from phase_pipe487 import Slot, Link, PACKET, RETURN, receiver
from phase_between487 import Observed, Between


class ChannelTests(unittest.TestCase):
    def test_numeric_only(self):
        src = io.BytesIO(PACKET.pack(0,1,*range(10)))
        sink = io.BytesIO()
        receiver(src,sink)
        record = RETURN.unpack(sink.getvalue())
        self.assertEqual(record[:-1], (0,1,*range(10)))
        self.assertGreater(record[-1],0)

    def test_unknown_sequences_and_masks_rejected(self):
        for k,v,m in [(1,0,1),(0,2,1),(0,0,64)]:
            with self.subTest(k=k,v=v,m=m):
                with self.assertRaises(ValueError):
                    receiver(io.BytesIO(PACKET.pack(k,v,*([m]*10))), io.BytesIO())

    def test_immutable_miss(self):
        class Fake:
            def submit(self,*args):
                pass
        s = Slot(Fake())
        snap = s.snapshot()
        s.published = (0,0,0,(1,)*10,0)
        self.assertIsNone(snap[1])
        self.assertIsNone(snap[3])
        with self.assertRaises(ValueError):
            s.snapshot()
        with self.assertRaises(ValueError):
            s.published = (0,0,0,(1,)*10,0)

    def test_reply_bound_to_ordinal(self):
        with Link() as p:
            slots = [Slot(p,i%2) for i in range(8)]
            for i,s in enumerate(slots):
                s.published = (0,0,0,(i,)*10,0)
        for i,s in enumerate(slots):
            seq,a,b,c = s.snapshot()[-1]
            self.assertEqual(seq,i+1)
            self.assertTrue(a<=b<=c<=s.after)
        with self.assertRaises(RuntimeError):
            p.submit(slots[0],0,(1,)*10)


class UseTests(unittest.TestCase):
    def test_access_styles_indistinguishable(self):
        for how in [lambda obj: obj['session'], lambda obj: obj.get('session')]:
            records=[]
            obj = Observed({'session':'one'},lambda:records.append(1))
            self.assertEqual(records,[])
            self.assertEqual(how(obj), 'one')
            self.assertEqual(how(obj), 'one')
            self.assertEqual(records,[1])

    def test_absence_and_unrelated_reads(self):
        obj = Observed({'x':1,'session':''}, self.fail)
        self.assertEqual(obj.get('x'),1)
        self.assertEqual(obj['session'],'')
        self.assertEqual(Observed({},self.fail).get('session','default'),'default')

    def test_without_and_with_field_access(self):
        for hidden in [True,False]:
            for used in [True,False]:
                b = Between(352000000)
                b.complete(0,'O',None if hidden else 401,'-',True,1,2)
                self.assertEqual(b.pause(3),(0,)*5)
                b.resume(4)
                b.complete(1,'O',None if hidden else 200,'session',True,5,6)
                self.assertFalse(b.used(0))
                if used:
                    self.assertTrue(b.used(1))
                    self.assertFalse(b.used(1))
                self.assertEqual(b.pause(7),(0 if hidden else 8,8,8*used,8,8*used))
                self.assertFalse(b.used(1))

    def test_no_session_no_consumption(self):
        b = Between(352000000)
        b.complete(0,'O',401,'-',True,1,2)
        self.assertFalse(b.used(0))
        b.pause(3)
        b.resume(4)
        b.complete(1,'J',200,'session',True,5,6)
        self.assertFalse(b.used(1))
        self.assertEqual(b.pause(7),(0,)*5)

    def test_same_evidence_opposite_purposes(self):
        def replay():
            b=Between(352000000)
            b.complete(0,'O',401,'-',True,1,2)
            b.pause(3)
            b.resume(4)
            b.complete(1,'O',200,'session',True,5,6)
            b.used(1)
            return b.pause(7)[-1]
        a,c = replay(),replay()
        self.assertEqual(a,c)
        self.assertEqual(a,8)
        self.assertFalse(c & 1)
