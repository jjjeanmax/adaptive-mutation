"""Fictional joins and clock boundaries for support116."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import support116 as v


def event(t,obj=1,service='main',method='GET',status=200):
    return dict(occurred_s=t/1000,received_s=(t+1)/1000,source='http',method=method,
                status=status,path=obj,target=service,local_ref=(service,obj),bytes=123)


def c(t,actor='legit',status=200):
    return dict(time_s=t/1000,actor=actor,status=status)


def fixture(ts=(45,95,145),role='legit'):
    return dict(events=[event(t-3,j) for j,t in enumerate(ts)],clients=[c(t,role) for t in ts],
                truth=[dict(time_s=0,state=0),dict(time_s=.2,state=3)])


def chain(r):
    return v.raw_chains(r,v.possibilities(r))


def online(r,events=None):
    if events is None:
        events=r['events']
    batches=[[] for _ in v.TICKS]
    for e in events:
        k=v.bisect_right(v.TICKS,v.ns(e['received_s']))
        batches[k].append(e)
    aux,_=v.clients(r['clients'],v.Random(7))
    return v.delivered(r,chain(r)[2],batches,aux)


class TestSupport(unittest.TestCase):
    def test_exact_pace_and_target(self):
        for t,ok in ((49,0),(50,1),(250,1),(251,0)):
            r=fixture((45,45+t,45+2*t))
            m=chain(r)[0][3,'legit']
            self.assertEqual((m['status'],m['paced_shape'],m['resolved_shape']),(1,ok,1))
        r['events'][0]['target']='other'
        self.assertEqual(chain(r)[0][3,'legit']['service'],0)

    def test_joint_assignments_inside_one_block(self):
        a,b,c=1,2,3
        group=[{a:5,b:7},{a:6,b:5}]
        d={a:group,b:group,c:[{c:11},{c:12}]}
        self.assertEqual(set(v.options(d,(a,b,c))),{(5,7,11),(6,5,11),(5,7,12),(6,5,12)})

    def test_ambiguous_is_only_a_possible_match(self):
        r=fixture()
        r['events'].append(event(43,2))
        r['clients'].append(c(46,'agent'))
        m=chain(r)[0][3,'legit']
        self.assertEqual((m['shape'],m['resolved_shape']),(1,0))

    def test_strict_cut_and_reference(self):
        m,votes=online(fixture())
        self.assertEqual(m[3,'legit']['signal_in_q0'],1)
        self.assertEqual(votes[3][0],1)
        m,votes=online(fixture((50,100,150)))
        self.assertEqual(votes[3][3],1)
        self.assertEqual(m[3,'legit']['signal_in_q0'],0)

    def test_superseded_before_query(self):
        r=fixture()
        r['events'].append(event(146,3))
        r['clients'].append(c(149))
        self.assertFalse(online(r)[1])

    def test_signal_not_necessarily_consistent_under_full_order(self):
        r=fixture()
        other=event(143,2)
        r['events'].append(other)
        r['clients'].append(c(150,'agent'))
        observed=r['events'][:2]+[other]
        a,_=online(r,observed)
        self.assertEqual(a[3,'legit']['ambiguous_signal'],1)
        other['received_s']=.146
        b,_=online(r,observed)
        self.assertEqual(b[3,'legit']['incompatible_signal'],1)

    def test_reverse_candidate(self):
        r=fixture()
        r['events'].append(event(43,4))
        r['clients'].append(c(46,'agent'))
        m,_=online(r,r['events'][:-1])
        self.assertEqual((m[3,'legit']['one_http'],m[3,'legit']['both_unique']),(1,0))

    def test_match_requires_same_signature_and_role_opposite(self):
        first=fixture()
        other=fixture((245,295,345),'agent')
        for k in ('events','clients'):
            first[k].extend(other[k])
        self.assertEqual(chain(first)[1][3,'paced_shape'],1)
        first['events'][5]['bytes']+=1
        self.assertEqual(chain(first)[1][3,'one'],2)
        self.assertEqual(chain(first)[1][3,'paced_shape'],0)

    def test_post_rejections(self):
        r=fixture()
        r['clients']=[c(85,status=401),c(145,status=403)]
        r['events']=[event(80,method='POST',status=401),event(141,method='POST',status=403)]
        self.assertEqual(online(r)[0][2,'legit']['signal'],1)
        r['events'][1]['path']=9
        self.assertFalse(chain(r)[0][2,'legit']['shape'])

    def test_counts_are_per_stream(self):
        out={}
        m=chain(fixture((45,95,145,195)))[0]
        v.tally(out,m,v.RAW)
        self.assertEqual(out['q3_legit']['status'],[2,1])
        self.assertEqual(out['q3_agent']['status'],[0,0])

if __name__=='__main__':
    unittest.main()
