"""Synthetic tests of prefix pairing and offline recovery without task labels."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from join115 import MS, Journal, assess, paths, selected


def event(t,code=401,peer=False,received=None):
    return dict(occurred_s=t/1000,received_s=(t+1 if received is None else received)/1000,
                method='POST',status=code,target='peer' if peer else 'direct',source='http',
                path='a',local_ref=[0,0])


def client(t,code=401,actor='agent'):
    return dict(time_s=t/1000,actor=actor,status=code)


def reply(t,status=401,lane=0):
    return [(t+50)*MS,t*MS,lane,status]


def obs(t,verb='POST',status=401,obj=0):
    return (t*MS,verb,status,(0,obj))


class Join(unittest.TestCase):
    def test_inclusive_windows(self):
        h=[obs(40),obs(300)]
        c=[reply(50),reply(300)]
        self.assertIn(2,paths(h,c,400*MS))
        self.assertFalse(paths(h,c,400*MS+1))
        self.assertFalse(paths([obs(39),obs(300)],c,400*MS))
        self.assertFalse(paths(h,[reply(50),reply(301)],400*MS))
        with self.assertRaises(ValueError):
            paths(h,c,350*MS)

    def test_two_sided_status_matching(self):
        h=[obs(90),obs(140)]
        c=[reply(100),reply(150)]
        self.assertIn(2,paths(h+[obs(141,status=403)],c,230*MS))
        self.assertFalse(paths(h+[obs(141,'GET')],c,230*MS))
        self.assertFalse(paths(h,c+[reply(140,lane=1)],230*MS))
        self.assertFalse(paths([obs(90),obs(140,obj=1)],c,230*MS))

    def test_multiple_supporters_and_conflicting_votes(self):
        h=[obs(t) for t in (40,65,140,165)]
        c=[reply(t+5,lane=i%2) for i,t in enumerate((40,65,140,165))]
        self.assertEqual(len(paths(h,c,230*MS)[2]),2)
        reads=[obs(t,'GET',200,j) for j,t in enumerate((20,70,120))]
        clients=[reply(t,200,2) for t in (28,78,128)]
        self.assertEqual(set(paths(h+reads,c+clients,221*MS)),{2,3})
        self.assertFalse(paths(reads[:2]+[obs(120,'GET',200,1)],clients,220*MS))

    def test_no_later_records_in_prefix(self):
        h=[[event(39),event(130)],[event(132)]]
        a=[dict(regular=[reply(45),reply(135)]),dict(regular=[])]
        self.assertEqual(selected(h,a,0,2),[((45*MS,39*MS),(135*MS,130*MS))])

    def test_lost_internal_competitor(self):
        h=[event(40),event(140)]
        j=Journal(dict(events=h+[event(42,peer=True)],clients=[client(45),client(145)]),h)
        c,l=assess(j,[((45*MS,40*MS),(145*MS,140*MS))],2,230*MS)
        self.assertEqual((c['all_consistent'],c['all_unique'],c['lost_http']),(1,0,1))
        self.assertEqual((l['consistent'],l['internal_http'],l['unique']),(2,1,1))

    def test_internal_used_in_place_of_late_direct(self):
        h=[event(40),event(42,peer=True)]
        j=Journal(dict(events=h,clients=[client(45)]),[event(40,received=100),h[1]])
        self.assertEqual(j.link(45*MS,42*MS,100*MS),('internal',{'late_http','direct_http'}))
        with self.assertRaises(ValueError):
            j.link(45*MS,42*MS,100*MS+1)

    def test_ambiguous_role_and_hidden_client(self):
        h=[event(40),event(41)]
        r=dict(events=h,clients=[client(45),client(50,actor='legit')])
        j=Journal(r,[h[0]])
        self.assertEqual(j.link(45*MS,40*MS,100*MS),
                         ('ambiguous',{'lost_http','direct_http','late_client'}))
        with self.assertRaises(ValueError):
            j.link(45*MS,40*MS,100*MS+1)

    def test_actor_alone_does_not_identify_the_return(self):
        h=[event(40),event(46)]
        r=dict(events=h,clients=[client(45),client(48)])
        j=Journal(r,[h[0]])
        self.assertEqual(j.link(45*MS,40*MS,96*MS)[0],'consistent')
        self.assertRaises(ValueError,j.link,48*MS,40*MS,100*MS)
        # Later response also occurred in the window but returned after the selected one.
        h[1]['occurred_s']=.044
        j=Journal(r,[h[1]])
        self.assertEqual(j.link(45*MS,44*MS,96*MS)[0],'other_return')

    def test_colliding_keys(self):
        with self.assertRaises(ValueError):
            Journal(dict(events=[event(45),event(45)],clients=[]),[])

    def test_other_actor_overlapping_in_time(self):
        h=[event(40),event(42,received=46)]
        r=dict(events=h,clients=[client(45),client(48,actor='legit')])
        j=Journal(r,[h[1]])
        self.assertEqual(j.link(45*MS,42*MS,96*MS)[0],'other_actor')

if __name__=='__main__':
    unittest.main()
