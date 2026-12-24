"""Short numerical and packet fixtures only, without external run archives."""
from hashlib import sha256
from pathlib import Path
import random
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify119 as v


EMPTY=[1,2,6,6,0,-1,0,6,-1]
PRESENT=[1,2,6,4,500001,499999,1,4,500001]


class Verify(unittest.TestCase):
    def test_select_unrounded_then_round(self):
        self.assertEqual(v.scores([0,0,0,0,.49999999,.50000001]),(500000,500000,5,500000))
        self.assertEqual(v.scores([0,.5,0,0,.5,0]),(500000,0,1,500000))
        self.assertEqual(v.scores([]),(0,-1,6,-1))
        for bad in ([1],[1,.1,0,0,0,-.1],[float('nan')]*6,[0]*6):
            with self.assertRaises(ValueError):
                v.scores(bad)

    def test_no_partial_or_inconsistent_rows(self):
        rows=[EMPTY[:] for _ in v.TICKS]
        rows[1]=PRESENT[:]
        v.validate(rows)
        with self.assertRaises(ValueError):
            v.validate(rows[:-1])
        for i,k,value in ((0,0,0),(0,1,-1),(0,2,0),(0,3,-1),(0,4,.0),(0,5,0),
                          (0,6,True),(0,7,5),(0,8,0),(1,2,5),(1,4,500000),(1,5,500002),
                          (1,6,0),(1,7,7),(1,8,1000001)):
            bad=[row[:] for row in rows]
            bad[i][k]=value
            with self.assertRaises(ValueError):
                v.validate(bad)

    def test_exact_arrival_cut_and_packet_fingerprint(self):
        class Draw:
            def random(self):
                return .9
            def randrange(self,n):
                return 0
        record=dict(run_id='x',source_status={k:'available' for k in v.SOURCES},
                    events=[dict(source='flow',received_s=t,occurred_s=t,bytes=1)
                            for t in (6/20,24.)])
        batches=[[] for _ in v.TICKS]
        batches[3]=[record['events'][0]]
        raw=v.p.encode([EMPTY for _ in v.TICKS])
        digest=sha256(b''.join(v.pack(batch) for batch in batches))
        saved=['x',[2,0,1],digest.hexdigest(),raw,{}]
        job,count,total=v.rebuild(record,saved,'single',Draw(),Draw())
        self.assertEqual(job[0],batches)
        self.assertEqual(count,[2,0,1])
        self.assertEqual(total,digest.digest())
        for k,bad in ((0,'y'),(1,[2,1,0]),(2,'f'*64),(3,v.p.encode([EMPTY]))):
            other=saved[:]
            other[k]=bad
            with self.assertRaises(ValueError):
                v.rebuild(record,other,'single',Draw(),Draw())

    def test_resample_both_schedules(self):
        import measure119 as b
        events=[dict(source='http',occurred_s=i/100,received_s=i/100,
                     target=str(i%4),path=str(i%3),method='GET',status=200,bytes=64)
                for i in range(120)]
        for idx,mode in enumerate(v.MODES):
            loss,delay=1192026+idx,1193026+idx
            batches,_=v.server(events,mode,random.Random(loss),random.Random(delay))
            perturbed=b.perturb([v.p.sanitize(e) for e in events],
                                'markov' if idx else 'sporadic',
                                random.Random(loss),random.Random(delay))
            decorated=b.attach(perturbed,[dict(events=events)],1.)
            self.assertEqual(batches,[batch for _,batch in b.slices(decorated,b.GRID)])

    def test_empty_model_and_altered_rows(self):
        # Exercise the actual pinned model on just two empty prefixes.
        with patch.object(v,'TICKS',(4,5)):
            empty=[[],[]]
            expected=[EMPTY[2:],EMPTY[2:]]
            status,maxima,_=v.numerical([(empty,expected)])
            self.assertEqual(status.total(),2)
            self.assertEqual(maxima,{'6':2})
            for k,reason in ((0,'channel'),(4,'observation'),(5,'maximum'),(6,'maximum')):
                wrong=[row[:] for row in expected]
                wrong[0][k]+=1
                with self.assertRaisesRegex(ValueError,reason):
                    v.numerical([(empty,wrong)])


if __name__=='__main__':
    unittest.main()
