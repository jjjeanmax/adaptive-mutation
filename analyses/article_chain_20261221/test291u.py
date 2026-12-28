"""Deterministic interleavings. No sleeps, no recorded timing trials."""
from contextlib import closing
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import diagnostic291u as t
import audit291u as audit


class Boundary(unittest.TestCase):
    def setUp(self):
        self.ctx=t.a.get_context('spawn')
        self.img=(tuple((k,p,1) for k in ('a','b') for p in '012'),
                  tuple((k,p,1) for k in ('a','b') for p in ('123' if k=='a' else '012')),
                  (('a',),('b',)),((0,),),(('a',2),('b',2)))
        self.names=('a','b')

    def test_in_progress(self):
        self.assertTrue(t.commit_copy(5,5,5,True))

    def test_finished(self):
        self.assertFalse(t.commit_copy(5,5,-5,True))

    def test_next(self):
        self.assertFalse(t.commit_copy(5,5,6,True))

    def test_unrelated(self):
        self.assertFalse(t.commit_copy(5,4,5,True))

    def test_missing(self):
        self.assertFalse(t.commit_copy(5,5,5,False))

    def test_lost_piece(self):
        with self.assertRaises(ValueError):
            t.assign((self.img[0][1:],*self.img[1:]),self.names,2)

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            t.assign(((self.img[0][1],*self.img[0][1:]),*self.img[1:]),self.names,2)

    def test_both(self):
        self.assertEqual(t.assign((self.img[0],self.img[0],*self.img[2:]),self.names,2),-1)

    def test_planned(self):
        self.assertEqual(t.assign((*self.img[:3],((1,),),self.img[-1]),self.names,2),-1)

    def test_expired(self):
        self.assertFalse(t.eligible(1,2,2,0,1,2+t.s.LIMIT_NS))

    def test_stale(self):
        self.assertFalse(t.eligible(1,2,3,0,1,2))

    def test_generation(self):
        with self.assertRaises(ValueError):
            t.assign(self.img,self.names,1)

    def test_serial(self):
        with closing(t.c.book(1000)) as db:
            op=t.Local(db,t.slot(self.ctx))
            op.arm(2,self.ctx.RawValue('q',2),t.now(),1,self.names,self.img)
            clocks=op.read(1)
            self.assertEqual(op.use_count,[0,1,0])
            self.assertTrue(op.progress<=op.applied<=op.published<op.finish)
            self.assertEqual(clocks[-1],500500)
            self.assertFalse(t.commit_copy(1,1,op.cell.value,True))

    def test_boundary_778(self):
        # The original receiver saw a positive ticket. The archive proves the
        # ticket was closed before its stamp. Replay both receiver paths with
        # identical simulated marker samples and times. No execution sleeps.
        raw=audit.json.loads(audit.read('timing291t.json'))
        samples=audit.decode(raw['rows'].encode())
        table=(dict(zip(raw['fields'],line,strict=True)) for _,pair in samples for line in pair)
        row=next(z for z in table if z['ticket']==778)
        self.assertEqual(row['observed'],778)
        self.assertEqual(row['received']-row['finish'],5000)
        self.assertEqual(row['received']-row['retired'],3400)
        ticket=778
        for upgraded,expected in ((False,1),(True,0)):
            responses=[]
            data=iter([('a',self.names,ticket,upgraded),None])
            pipe=SimpleNamespace(send=responses.append,recv=lambda:next(data),
                                 recv_bytes=lambda:t.WIRE.pack(b'a',2,0,1,row['source']))
            cm=unittest.mock.MagicMock()
            cm.send,cm.recv,cm.recv_bytes=pipe.send,pipe.recv,pipe.recv_bytes
            marker=SimpleNamespace(value=ticket)
            def ticks():
                yield row['send']
                marker.value=-ticket
                yield row['received']
                yield row['received']
                yield row['received']
            with patch.object(t,'now',side_effect=ticks()):
                t.receiver(cm,self.ctx.Value('q',2),marker)
            reply,stamp,gen,accepted,observed,first,provisional=responses[-1]
            self.assertEqual((stamp,gen,accepted,observed,provisional),
                             (row['received'],2,expected,ticket,1))


if __name__=='__main__':
    unittest.main()
