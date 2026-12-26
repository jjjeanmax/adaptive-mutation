"""Protocol tests on invented records. No archived requests or network."""
from contextlib import closing, contextmanager
from ctypes import c_ubyte
from importlib.util import find_spec
from os import environ
from pathlib import Path
import unittest

import capture184 as r
from phase_request_launch import Launch, Mirror, FRAME
from test_catalog182 import Confirmed, Link, item, masked, ok, stream, token


def make(gen=1, first=1, arm=3, width=2):
    queries = (item(0,0,0),item(1,2,255,1,'POST'))
    return (FRAME.pack(arm,gen,first,1,r.clock(),0,width,23,1)
            + r.a.c.encode(queries))


class Frames(unittest.TestCase):
    def test_wire_compatibility(self):
        p = make()
        self.assertEqual(len(p), FRAME.size+162)
        self.assertEqual(FRAME.unpack_from(p),r.HEADER.unpack_from(p)
                         +r.META.unpack_from(p,r.HEADER.size))
        self.assertEqual(p[7],3)

    def test_buffers(self):
        self.assertEqual(Mirror._length_, FRAME.size+81*r.WIDTH)
        with self.assertRaises(ValueError):
            Launch(Path(),None,bytes(Mirror._length_),executor=True)


@unittest.skipUnless('LAB02_LOCAL_LAUNCH' in environ,'optional local Windows probe')
class Protocol(unittest.TestCase):
    @contextmanager
    def pair(self):
        ctx = r.get_context('spawn')
        shared = ctx.RawArray(r.U,r.WIDTH+6)
        mirror = ctx.RawArray(c_ubyte,Mirror._length_)
        path = Path(environ['LAB02_LOCAL_LAUNCH'])
        with closing(Launch(path,shared,mirror,executor=False)) as writer, \
                closing(Launch(path,shared,mirror,executor=True)) as reader:
            yield writer, reader

    def test_addresses(self):
        with self.pair() as (w,d):
            frame = make(10,31)
            w.publish_bound(frame,r.clock(),bytes((2,32)))
            _,rows,extra = d.launch(frame,1,r.clock())
            self.assertEqual([x[-2:] for x in rows], [[2,1],[32,1]])
            self.assertEqual(extra[-4:], [1,392961,1,392961])
            with self.assertRaises(ValueError):
                d.launch(frame,1,r.clock())
            with self.assertRaises(ValueError):
                w.publish_bound(frame,r.clock(),bytes((2,32)))
            _,rows,_ = d.launch(make(11,33),1,r.clock())
            self.assertEqual([x[-2:] for x in rows], [[63,0],[63,0]])

    def test_crossed_context(self):
        with self.pair() as (w,d):
            for i,offset in enumerate((31,63,71,79,80),1):
                frame = make(11+i,35+2*i)
                w.publish_bound(frame,r.clock(),bytes((2,32)))
                bad = bytearray(frame)
                bad[FRAME.size+offset] ^= 1
                _,rows,_ = d.launch(bytes(bad),1,r.clock())
                self.assertEqual([x[-2:] for x in rows], [[63,0],[32,1]])

    def test_unrelated_group_and_alias(self):
        with self.pair() as (w,d):
            f = make(130,400)
            w.publish_bound(f,r.clock(),bytes((2,32)))
            other = bytearray(f)
            other[63] ^= 1
            _,rows,_ = d.launch(bytes(other),1,r.clock())
            self.assertEqual([x[-2:] for x in rows], [[63,0],[63,0]])
            g = make(131,402)
            w.publish_bound(g,r.clock(),bytes((2,32)))
            swap = g[:FRAME.size]+g[-81:]+g[FRAME.size:-81]
            _,rows,_ = d.launch(swap,1,r.clock())
            self.assertEqual([x[-2:] for x in rows], [[63,0],[63,0]])

    def test_rejects_bad_frame_without_consuming(self):
        with self.pair() as (w,d):
            frame = make(100,300)
            for x in (b'',frame[:-1],frame+b'0',frame[:-1]+b'\x02',
                      make(100,300,arm=5),make(100,300,width=0),
                      make(100,300,width=2**64-1),make(100,2**64-1)):
                with self.assertRaises(ValueError):
                    d.launch(x,1,r.clock())
                with self.assertRaises(ValueError):
                    w.publish_bound(x,r.clock(),bytes((1,2)))
            for masks in (b'',b'\x01',b'\x01\x00',b'\x40\x03',b'123'):
                with self.assertRaises(ValueError):
                    w.publish_bound(frame,r.clock(),masks)
            with self.assertRaises(ValueError):
                d.launch(frame,2,r.clock())
            w.publish_bound(frame,r.clock(),bytes((1,2)))
            self.assertEqual(d.launch(frame,1,r.clock())[1][0][-2:],[1,1])

    @unittest.skipUnless(find_spec('_phase_frontier'),'optional extension')
    def test_process_pair(self):
        with r.pair(Path(environ['LAB02_LOCAL_LAUNCH'])) as (pipe,w):
            pipe.send_bytes(b'reset')
            self.assertEqual(pipe.recv_bytes(),r.FINISHED.pack(1))
            xs = item(0,0,0),item(1,2,255,1,'POST')
            links = (Link(token(0),token(0)),Link(token(1),token(1)))
            for j,k in enumerate((3,1,4,0,2,5,6),5):
                obs = stream(Confirmed) if k in r.LIVE else None
                n = 256 if j%2 else 1
                arm,back,payload,extra,results = r.run(pipe,w,obs,1,k,j,2*j,n,
                    0,tuple(map(masked,xs)),xs,links)
                self.assertEqual(results,tuple(ok(x,j,2*j+i,n) for i,x in enumerate(xs)))
                self.assertEqual(payload,[63,63] if obs else [])
                self.assertIsNone(extra)
                r.a.validate(arm,2 if obs else 0,[63,63],back)
