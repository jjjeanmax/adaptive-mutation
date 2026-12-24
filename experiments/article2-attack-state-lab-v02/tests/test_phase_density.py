"""Passive two-scope, data loss, naming and boundary checks."""
from pathlib import Path
import copy
import random
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from phase_replay.density_fit import original, BASE, attach, thin, SOURCES
from phase_density import DensityStream, repeat_features, extension
from phase_gaps import Routine
from phase_support import SupportStream


def event(t,ref=(2,7)):
    return dict(source='http',method='GET',status=200,bytes=50,occurred_s=t,
                received_s=t+.001,local_ref=ref)


class Repeats(unittest.TestCase):
    def test_invariant(self):
        a = [(.1,(2,1)),(.2,(2,2)),(.5,(2,1)),(.6,(3,3))]
        b = [(t,(999-j,2000+k)) for t,(j,k) in a]
        self.assertEqual(repeat_features(a,.65),repeat_features(b,.65))
        self.assertNotEqual(repeat_features(a,.65),repeat_features(a[:-1]+[(.6,(2,2))],.65))
        self.assertIsNone(repeat_features(a+[(.62,None)],.65))
        self.assertEqual(len(repeat_features([],.2)),44)

    def test_attach_scope(self):
        a,b,c = (event(t) for t in [.1,.2,.3])
        raw = [dict(e,path='opaque',target=n) for e,n in zip([a,b,c],['s','s','u'])]
        for e in [a,b,c]:
            e.pop('local_ref')
        out = attach([b,c,a],[dict(events=raw)],1.)
        self.assertEqual(out[0]['local_ref'],out[-1]['local_ref'])
        self.assertNotEqual(out[0]['local_ref'],out[1]['local_ref'])
        self.assertFalse(any('path' in e or 'target' in e for e in out))
        with self.assertRaises((ValueError,AssertionError,RuntimeError)):
            attach([a],[dict(events=raw+[dict(raw[0],target='diff')])],1.)

    def test_thin(self):
        rows = [event(i*.1+j*.001) for i in range(32) for j in range(4)]
        saved = copy.deepcopy(rows)
        lex = Routine([[0]*4])
        self.assertEqual(rows,thin(rows,'residual',random.Random(1),lex))
        kept = thin(rows,'thin',random.Random(1),lex)
        self.assertLess(len(kept),len(rows))
        self.assertGreater(len(kept),0)
        self.assertTrue(all(sum(e in kept for e in rows[i:i+4]) in (0,4)
                            for i in range(0,len(rows),4)))
        self.assertEqual(rows,saved)

    def test_extension(self):
        lex = Routine([[0]*4])
        history = [(i+.001*j,0,i+.051+j*.001) for i in (.1,.3,.75) for j in range(4)]
        self.assertTrue(extension(history,20,lex))
        self.assertFalse(extension(history[4:],20,lex))
        self.assertFalse(extension([(a,0,a+.01) for a,_,_ in history],20,lex))
        self.assertFalse(extension(history,21,lex))


class Scope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = original(BASE)[:3]

    def test_scoped_interleaving_and_close(self):
        a,b = ('s','a'),('s','b')
        live = DensityStream(*self.params)
        clean = SupportStream(*self.params)
        for i in range(4,17):
            t=i*.05
            v=live.cut(a,t,[event(t-.01)],SOURCES)
            u=clean.cut(a,t,[event(t-.01)],SOURCES)
            self.assertEqual(u[2],v[1])
            self.assertEqual(v[2],v[3][:703])
            self.assertEqual(len(v[3]),747)
            self.assertIsNone(live.cut(b,t,[event(t-.01,None)],SOURCES)[3])
        live.close(a)
        self.assertEqual(list(live.resources),[b])
        self.assertNotIn(a,live.core.state.history)
        live.close(b)
        self.assertFalse(live.resources)

    def test_gap_clears_and_blocks(self):
        s = DensityStream(*self.params)
        key = ('s','a')
        s.cut(key,.2,[event(.1)],SOURCES)
        self.assertEqual(s.cut(key,.25,[],dict(SOURCES,flow=False)),
                         ('missing_source',None,None,None))
        self.assertNotIn(key,s.resources)
        self.assertEqual(s.cut(key,.30,[event(.29)],SOURCES),
                         ('recovering',None,None,None))

    def test_reject_bad_link_and_future(self):
        for bad in (event(.1,('leak',0)),event(.1,(True,1)),event(.1,(4,)),event(.2)):
            with self.assertRaises(ValueError):
                DensityStream(*self.params).cut(('s','a'),.2,[bad],SOURCES)
