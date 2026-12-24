from collections import Counter, defaultdict
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiments'/'article2-attack-state-lab-v02'))
import parallel109 as p
import score109 as s
from verify109 import reconstruct


def evt(t,resource='ref'):
    return dict(source='http',occurred_s=t,received_s=t,method='GET',status=200,bytes=68,
                path=resource,target='endpoint',hidden='ignore')


def sample():
    return [dict(events=[evt(0.1),evt(.201,'two')],truth=[5]),
            dict(events=[evt(0.1),evt(.2)],truth=[0])]


class Parallel(unittest.TestCase):
    def test_isolate_or_move(self):
        for mode,expected in [('split',[1,1]),('pool',[2]),('conflict',[0,1]),('shared',[0,2])]:
            test=p.prepare(9,sample())[0]
            rows=[(k,i,i==0,v,obj) for k,i,_,v,obj in test]
            out=p.Ingress(5,mode).intake(4,rows)
            self.assertEqual([len(x['events']) for x in out],expected)
            self.assertNotIn('hidden',str(out))
            self.assertNotIn('truth',str(out))
            for body in out:
                for e in body['events']:
                    self.assertEqual(e['local_ref'],[0,0])
                    self.assertNotIn('target',e)

    def test_cut_is_strict(self):
        batches=p.prepare(2,sample())
        self.assertEqual([len(b) for b in batches[:3]],[2,2,0])
        self.assertEqual(batches[1][0][3]['received_s'],.2)

    def test_independent_composition_with_ties(self):
        rows=[dict(events=[evt((i+.5)/100,'k'+str(i%7)) for i in range(50)]) for _ in range(2)]
        control,n,flips=reconstruct(rows,13)
        self.assertEqual(n,100)
        self.assertGreater(flips,0)
        data=p.prepare(13,rows)
        for mode in p.MODES:
            ingress=p.Ingress(13,mode)
            got=[[] for _ in ingress.lanes]
            for j,batch in enumerate(data):
                out=ingress.intake(j+4,batch)
                for k,r in enumerate(out):
                    got[k].extend(r['events'])
            self.assertEqual(got,control[mode])

    def test_legacy_replay_rejects_mismatched_clocks(self):
        # Legacy archive bins used 6*.05 whereas admission uses 6/20.
        # An inconsistency must not be silently placed into the previous cut.
        with self.assertRaisesRegex(ValueError,'cut rounding'):
            p.prepare(0,[dict(events=[evt(.3)]),dict(events=[])])

    def test_receipt_at_transition_and_horizon(self):
        table=[Counter() for _ in range(6)]
        refs=([0,200_000_000],[0,3])
        v=s.assess(table,refs,(200_000_000,200_000_000,0,0,0),0)
        self.assertEqual(v,(0,0,'late'))
        self.assertEqual(table[3]['use_wrong'],1)
        s.assess(table,refs,(s.STOP,s.STOP,6,0,3),0)
        self.assertEqual(table[3]['use_n'],1)
        self.assertEqual(table[3]['late'],1)

    def test_exact_deadline_and_abstention(self):
        table=[Counter() for _ in range(6)]
        for q,pad,name in ((1,0,'hit'),(1,1,'late'),(6,0,'unknown'),(3,0,'wrong')):
            self.assertEqual(s.assess(table,([0],[1]),(1,1+s.DUE,6,0,q),pad)[2],name)
        self.assertEqual(table[1]['n'],4)
        self.assertTrue(s.rate(Counter(n=20,hit=16,wrong=1)))
        self.assertFalse(s.rate(Counter(n=19,hit=16,wrong=1)))
        self.assertFalse(s.rate(Counter(n=20,hit=15,wrong=0)))

    def test_symmetric_paired_count(self):
        counts=defaultdict(Counter)
        for a,b in [((0,5,'wrong'),(5,5,'hit')),((5,5,'hit'),(0,0,'hit')),
                    ((0,6,'unknown'),(3,6,'unknown')),((3,3,'hit'),(3,3,'hit'))]:
            s.paired(counts,a,b)
        self.assertEqual(counts['different']['both_hit'],1)
        self.assertEqual(counts['same']['both_hit'],1)
        self.assertEqual(counts['q0q5']['wrong_as_neighbor'],1)
        self.assertEqual(counts['q0q3']['any_unknown'],1)
