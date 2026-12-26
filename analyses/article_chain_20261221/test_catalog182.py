"""Protocol tests with invented keys. No incident archive or network required."""
from contextlib import closing
from importlib.util import find_spec
from os import environ
from pathlib import Path
import unittest

import capture182 as run
from phase_request_catalog import Catalog, Confirmed, Result, verify
from phase_request_series import Link
from test_early181 import item, token, masked, stream


def ok(x, gen=1, serial=1, n=1):
    first = 256*((256*x.service+x.query.resource)*2+int(x.query.method=='POST'))+1
    return Result(gen,serial,first,n*first+n*(n-1)//2)


class Service(unittest.TestCase):
    def test_addressed(self):
        for h in range(3):
            for o in (0,255):
                for v in ('GET','POST'):
                    x = item(0,h,o,verb=v)
                    for n in (1,256):
                        self.assertTrue(verify(x,ok(x,n=n),1,1,n))

    def test_no_alias(self):
        x = item(0)
        for y in (item(0,0),item(0,1,1),item(0,verb='POST'),item(0,3),item(0,1,256)):
            self.assertFalse(verify(x,ok(y),1,1,1))

    def test_receipt_identity_and_totals(self):
        x = item(0)
        for k,v in enumerate(ok(x)):
            r = list(ok(x))
            r[k] = v+1
            self.assertFalse(verify(x,Result(*r),1,1,1))
        self.assertFalse(verify(x,ok(x),1,1,256))
        self.assertFalse(verify(x,ok(x),True,1,1))


@unittest.skipUnless(find_spec('_phase_frontier'), 'optional compiled lookup')
class Recovery(unittest.TestCase):
    def start(self):
        obs = stream(Confirmed)
        x = item(0)
        payload = obs.submit(0,(masked(x),),(x,),1,1,1)
        self.assertEqual(payload,bytes([63]))
        self.assertFalse(obs.recent)
        return obs,x,(Link(token(0),token(0)),)

    def test_only_after_closure(self):
        obs,x,links = self.start()
        self.assertTrue(obs.commit(links,(ok(x),)))
        self.assertEqual(obs.restored,1)
        self.assertIn((x.service,x.query.resource),obs.recent[token(0)])
        self.assertFalse(obs.commit(links,(ok(x),)))

    def test_loss(self):
        obs,x,links = self.start()
        self.assertTrue(obs.commit(links,(None,)))
        self.assertEqual(obs.restored,0)
        self.assertNotIn((x.service,x.query.resource),obs.recent.get(token(0),()))

    def test_wrong_receipt(self):
        for gen,serial in ((1,2),(2,1)):
            obs,x,links = self.start()
            self.assertFalse(obs.commit(links,(ok(x,gen,serial),)))
            self.assertFalse(obs.valid)
            self.assertFalse(obs.recent)

    def test_group_atomic(self):
        obs = stream(Confirmed)
        xs = item(0),item(1,2)
        obs.submit(0,tuple(map(masked,xs)),xs,1,1,1)
        self.assertFalse(obs.commit((Link(token(0),token(0)),Link(token(1),token(0))),
                                    (ok(xs[0]),ok(xs[0],serial=2))))
        self.assertFalse(obs.recent)
        self.assertEqual(obs.restored,0)

    def test_replay(self):
        obs,x,links = self.start()
        self.assertTrue(obs.commit(links,(ok(x),)))
        y = item(1)
        with self.assertRaises(ValueError):
            obs.submit(1,(y,),(y,),1,2,1)


@unittest.skipUnless('LAB02_LOCAL_CATALOG' in environ, 'optional local Windows probe')
class Async(unittest.TestCase):
    def test_ordinary_and_observed(self):
        with run.pair(Path(environ['LAB02_LOCAL_CATALOG'])) as (pipe,writer):
            pipe.send_bytes(b'reset')
            self.assertEqual(pipe.recv_bytes(),run.FINISHED.pack(1))
            xs = item(0,0,0),item(1,2,255,1,'POST')
            links = (Link(token(0),token(0)),Link(token(1),token(1)))
            for p in (0,3,4,5):
                if p in run.LIVE and not find_spec('_phase_frontier'):
                    continue
                obs = stream(Confirmed) if p in run.LIVE else None
                arm,back,payload,extra,results = run.run(pipe,writer,obs,1,p,p+5,2*p+5,
                    256,0,tuple(map(masked,xs)),xs,links)
                self.assertEqual(results,tuple(ok(x,p+5,2*p+5+j,256) for j,x in enumerate(xs)))
                self.assertEqual(payload,[63,63] if obs else [])
                self.assertEqual(extra is not None,p==4)

    def test_reject_partial_packet(self):
        cell = run.get_context('spawn').RawArray(run.U,run.WIDTH+6)
        with closing(Catalog(Path(environ['LAB02_LOCAL_CATALOG']),cell,executor=True)) as db:
            for body in (b'a'*80,run.a.c.encode((masked(item(0)),)),
                         run.a.c.encode((item(0,3),)),run.a.c.encode((item(0,1,256),))):
                with self.assertRaises(ValueError):
                    db.packet(0,1,1,1,run.clock(),1,body)
