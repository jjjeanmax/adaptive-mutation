"""Only synthetic input schedules and the pinned score path, no rule replay."""
from pathlib import Path
import random
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify114 as v


class Draws:
    def __init__(self,*values):
        self.values=iter(values)

    def random(self):
        return next(self.values)

    def randrange(self,n):
        value=next(self.values)
        if not 0<=value<n:
            raise AssertionError('jitter draw')
        return value


def http(at,host='red',path='p',status=200):
    return dict(source='http',occurred_s=at-.01,received_s=at,method='GET',status=status,
                bytes=100,target=host,path=path)


def client(at,actor='a'):
    return dict(time_s=at,actor=actor,status=200)


class Rebuild(unittest.TestCase):
    def test_strict_server_cut_and_order(self):
        raw=[http(.20,'first'),http(.21,'second'),http(.23,'second'),http(24.)]
        jobs,counts=v.server(raw,'single',Draws(.1,.2,.3,.4),Draws(50000,0,20000,0))
        self.assertEqual(counts,[4,0,1])
        self.assertFalse(jobs[0])
        self.assertEqual([x['local_ref'] for x in jobs[1]],[[0,0]])
        self.assertEqual([x['local_ref'] for x in jobs[2]],[[1,1],[0,0]])
        for item in jobs[1]+jobs[2]:
            self.assertFalse({'target','path'} & item.keys())

    def test_burst_transition_and_restart(self):
        raw=[http(.01+i*.01) for i in range(4)]
        jobs,counts=v.server(raw,'bursts',Draws(0.,.9,.1,.0,.2),Draws(0))
        self.assertEqual(counts,[4,3,0])
        self.assertEqual(jobs[0][0]['received_s'],raw[2]['received_s'])
        self.assertEqual(v.server(raw,'bursts',Draws(.1,.9,.9,.9,.9),
                                  Draws(0,0,0,0))[1],[4,0,0])

    def test_strict_client_boundary_and_equality(self):
        ret,missing=v.clients([client(.15),client(.199999999,'b'),client(23.95)],
                              Draws(.1,.2,.1))
        self.assertEqual(missing,0)
        self.assertFalse(ret[0]['regular'])
        self.assertEqual(ret[1]['regular'][0],[200000000,150000000,0,200])
        self.assertEqual(ret[0]['zero'][1],[199999999,199999999,1,200])
        self.assertEqual(sum(len(x['zero']) for x in ret),3)
        self.assertEqual(sum(len(x['slow']) for x in ret),2)
        self.assertEqual(sum(len(x['regular']) for x in ret),2)

    def test_loss_pseudonyms_follow_first_surviving_receipt(self):
        events=[client(.2,'red'),client(.3,'blue'),client(.4,'red')]
        batches,missing=v.clients(list(reversed(events)),Draws(.01,.9,.9))
        self.assertEqual(missing,1)
        self.assertEqual([r[2] for b in batches for r in b['regular']],[0,1,0])
        self.assertEqual([r[2] for b in batches for r in b['loss']],[0,1])
        self.assertNotIn(b'red',v.pack(batches))

    def test_hash_covers_scope_and_returns(self):
        batches=[[] for _ in v.ENDS]
        messages,_=v.clients([client(.01)],Draws(.9))
        a=v.packets(0,batches,messages)
        self.assertNotEqual(a,v.packets(1,batches,messages))
        messages[0]['zero'][0][-1]=401
        self.assertNotEqual(a,v.packets(0,batches,messages))
        with self.assertRaises(ValueError):
            v.packets(0,batches[:-1],messages)

    def test_synthetic_random_reconstruction(self):
        raw=[http((i+1)*.025,str(i%3),str(i%7)) for i in range(1000)]
        returns=[client((i+1)*.025,str(i%4)) for i in range(1000)]
        for idx,mode in enumerate(v.MODES):
            loss,delay,drops=1142026+idx,1143026+idx,1144026+idx
            rows,_=v.server(raw,mode,random.Random(loss),random.Random(delay))
            clean=[v.p.sanitize(e) for e in raw]
            orig=v.b.perturb(clean,'markov' if idx else 'sporadic',
                             random.Random(loss),random.Random(delay))
            decorated=v.b.attach(orig,[dict(events=raw)],1.)
            self.assertEqual(rows,[batch for _,batch in v.b.slices(decorated,v.b.GRID)])
            self.assertEqual(v.clients(returns,random.Random(drops))[0],
                             v.b.returns(dict(clients=returns),random.Random(drops)))

    def test_malformed_rows_and_flags(self):
        valid=[[1,2,6,6,0,-1,0] for _ in v.TICKS]
        v.validate(valid)
        with self.assertRaises(ValueError):
            v.validate(valid[:-1])
        for i,value in ((0,0),(1,0),(2,7),(4,True),(5,-2),(6,2),(6,True)):
            bad=[row[:] for row in valid]
            bad[-1][i]=value
            with self.assertRaises(ValueError):
                v.validate(bad)

    def test_source_mismatch_fails_independently_of_scores(self):
        # The first empty observation cannot carry the observed status.
        server=[[] for _ in v.TICKS]
        expected=[[6,6,0,-1,0] for _ in v.TICKS]
        counts,_=v.numerical([(server,expected)])
        self.assertEqual(counts.total(),len(v.TICKS))
        expected[0][4]=1
        with self.assertRaisesRegex(ValueError,'observed status'):
            v.numerical([(server,expected)])
        expected[0]=[0,6,0,-1,0]
        with self.assertRaisesRegex(ValueError,'score mismatch'):
            v.numerical([(server,expected)])
