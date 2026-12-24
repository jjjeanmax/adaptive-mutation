"""Fictional input-only service sequences. No worker or model is started."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import owner117 as m
from owner117 import MS


def http(t,which='peer',verb='GET',path=None):
    if path is None:
        path=('/records/1' if which=='peer' else '/relay/1') if verb=='GET' else (
              '/session' if which=='peer' else '/relay')
    return dict(occurred_s=t/1000,received_s=(t+.1)/1000,source='http',status=200,
                method=verb,target=which,path=path,bytes=100)


def flow(t):
    return dict(source='flow',occurred_s=t/1000,received_s=(t+.1)/1000,bytes=100)


def client(t,actor='legit'):
    return dict(time_s=t/1000,actor=actor,status=200)


def triple(verb='GET'):
    return [http(97,verb=verb),flow(99),http(100,'main',verb)]


def path(events,clients,cut=200*MS):
    return m.extract([m.project(e,True) for e in events],[(v*MS,lane,200)
                     for v,lane in clients],cut)


class TestOwner(unittest.TestCase):
    def test_closed_bounds(self):
        h=triple()
        self.assertTrue(path(h,[(110,0)],250*MS))
        self.assertFalse(path(h,[(110,0)],250*MS+1))
        self.assertFalse(path(h,[(111,0)]))
        self.assertFalse(path([http(96),*h[1:]],[(101,0)]))

    def test_post_previous_return_at_boundary(self):
        h=triple('POST')
        self.assertTrue(path(h,[(55,0),(105,0)]))
        self.assertFalse(path(h,[(54,0),(105,0)]))
        self.assertFalse(path(h,[(55,1),(105,0)]))

    def test_overlapping_transfers(self):
        source=[http(90),http(91),flow(92),flow(93),http(94,'main'),http(95,'main')]
        f=m.forwarding(source)
        self.assertEqual(len(f[4]),4)
        self.assertEqual(len(f[5]),4)

    def test_wrong_mapping_fails(self):
        with self.assertRaises(ValueError):
            m.forwarding([http(97),flow(99),http(100,'main',path='/relay/2')])

    def test_inactive_route_does_not_forward(self):
        x=dict(http(95,'main'),status=409)
        self.assertEqual(m.forwarding([x,*triple()]),{3:{(1,2)}})

    def test_no_flow_or_double_left(self):
        h=triple()
        self.assertFalse(path([h[0],h[-1]],[(105,0)]))
        self.assertFalse(path(h+[http(98)],[(105,0)]))
        self.assertFalse(path(h+[flow(98)],[(105,0)]))

    def test_role_reconstruction_and_duplicate_ticks(self):
        h=triple()
        a=m.Archive(dict(events=h,clients=[client(105)]),h)
        z=path(h,[(105,0)])
        r,d=m.summarize([(200*MS,z),(250*MS,z)],a)
        self.assertEqual(r[5]['chains']['resolved_both_legit'],1)
        self.assertEqual(r[5]['ticks']['resolved_both_legit'],2)
        self.assertEqual(r[5]['records']['http_union'],2)
        self.assertEqual(d['ticks_with_chain'],2)

    def test_missing_other_left(self):
        h=triple()
        extra=http(98,which='reg',path='/other')
        a=m.Archive(dict(events=[h[0],extra,*h[1:]],clients=[client(99,'agent'),client(103)]),h)
        marks=a.verify(path(h,[(103,0)])[0],200*MS)
        self.assertTrue({'left_lost','hidden_competitor','resolved_both_legit'}<=marks)

    def test_late_client_may_leave_direct_return_ambiguous(self):
        h=triple()
        extra=http(101,which='reg',path='/other')
        a=m.Archive(dict(events=h+[extra],clients=[client(103),client(110,'agent')]),h+[extra])
        marks=a.verify(path(h,[(103,0)])[0],160*MS)
        self.assertTrue({'client_late','ambiguous_return','direct_ambiguous'}<=marks)

    def test_wrong_phase_does_not_affect_service_check(self):
        h=triple()
        a=m.Archive(dict(events=h,clients=[client(105,'agent')]),h)
        marks=a.verify(path(h,[(105,0)])[0],200*MS)
        self.assertTrue({'resolved_both_agent','first_internal','last_relay','full_unique'}<=marks)

    def test_internal_pair_and_return_can_belong_to_different_lanes(self):
        h=triple()
        h[2]=http(100,which='reg',path='/other')
        outer=http(102,'main')
        a=m.Archive(dict(events=h+[outer],clients=[client(101),client(103,'agent')]),h)
        picked=path(h,[(101,0)])
        tags=a.verify(picked[0],153*MS)
        self.assertTrue({'original_lost','cross_client','resolved_legit','wrong_forwarding',
                         'original_agent','client_late'}<=tags)
        self.assertNotIn('resolved_both_legit',tags)
        x,_=m.summarize([(153*MS,picked)],a)
        self.assertEqual(x[5]['ticks']['all_inconsistent'],1)
        cut=153*MS
        x,_=m.summarize([(cut,picked)],a,{cut:5},([0,cut],[5,4]))
        self.assertEqual(x[5]['accelerated']['cross_only_right'],1)
        x,_=m.summarize([(cut,picked)],a,{cut:5},([0,cut],[4,5]))
        self.assertEqual(x[5]['accelerated']['cross_only_wrong'],1)

    def test_final_packet_never_counted(self):
        h=[[] for i in range(477)]
        c=[{'regular':[]} for i in range(477)]
        self.assertEqual(len(list(m.prefixes(h,c))),476)

if __name__=='__main__':
    unittest.main()
