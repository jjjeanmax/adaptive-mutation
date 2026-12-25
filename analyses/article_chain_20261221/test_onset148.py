from collections import Counter
from itertools import product
import unittest

import onset148 as a


def fixture(rows):
    """Two episodes. Each row gives registration, return and actor."""
    events = [dict(request_id=i,source='http',target='local',received_s=t)
              for i,(t,_,_) in enumerate(rows)]
    clients = [dict(actual_response_binding=dict(request_id=i),actor=actor,time_s=u)
               for i,(_,u,actor) in enumerate(rows)]
    return dict(observation_end_s=2,events=events,clients=clients[::-1],
                truth=[dict(time_s=t,state=q) for t,q in
                       ((0,0),(1,3),(1.4,5),(1.5,0),(1.9,1),(2,2))],
                episodes=[dict(started_s=1,ended_s=1.5),dict(started_s=1.6,ended_s=2)])


class OnsetTests(unittest.TestCase):
    def test_strict_window_and_episode(self):
        run = fixture([(1,1,'agent'),(1.01,1.02,'legit'),(1.03,1.03,'agent'),
                       (1.249999,1.26,'agent'),(1.25,1.26,'agent'),
                       (1.4,1.41,'agent'),(1.45,1.5,'agent'),
                       (1.62,1.63,'agent'),(1.99,2,'agent')])
        self.assertEqual(a.direct(run),[(3,(2,3),(3,)),(5,(6,),(6,)),
                                         (0,(),()),(1,(8,),(8,))])

    def test_refuse_bad_client_join(self):
        run = fixture([(1.1,1.1,'agent'),(1.2,1.2,'agent')])
        run['clients'][0] = run['clients'][1]
        with self.assertRaises(ValueError):
            a.direct(run)
        with self.assertRaises(ValueError):
            a.direct(fixture([(1.1,1.09,'agent')]))

    def test_two_methods_on_small_clocks(self):
        # All combinations include both a start tie and exactly 250 ms.
        ticks = [1,1.01,1.10,1.249,1.25,1.251]
        for flags in product((False,True),repeat=len(ticks)):
            rows = [(at,round(at+0.001*flag,3),'agent')
                    for at,flag in zip(ticks,flags)]
            change = a.edges.Change(a.ref.clock(1),3,tuple(range(len(rows))),None)
            refs = [(a.ref.clock(at),a.ref.clock(back)) for at,back,_ in rows]
            got = a.opportunity(change,refs)
            self.assertEqual(got,a.direct(fixture(rows))[0])
            self.assertEqual(got[1],(1,2,3))
            self.assertEqual(got[2],tuple(k for k in (1,2,3) if flags[k]))

    def test_no_credit_across_calls(self):
        # A correct answer with no room and an ambiguous one with room
        # cannot together establish one correct answer with room.
        c = Counter()
        a.hits(c,3,(0,1),(1,),[8,9])
        self.assertEqual((c['right_250'],c['right_250_with_room']),(1,0))
        a.hits(c,3,(0,1),(0,1),[8,8])
        self.assertEqual((c['right_250'],c['right_250_with_room']),(2,1))

    def test_public_totals_and_prior(self):
        saved = a.read('onset148')
        self.assertEqual(saved['pins'],a.PINS)
        for name,pin in saved['pins'].items():
            self.assertEqual(a.digest(a.HERE/(name+'.json')),pin)
        prior = a.read('handover144')
        self.assertEqual(saved['counts'],prior['counts'])
        g,r = saved['groups'],saved['outcomes']
        self.assertEqual(g['all'],dict(changes=108,no_call=18,zero_room_only=77,
                                       first_with_room=10,later_only=3,any_with_room=13,
                                       calls=151,calls_with_room=14))
        self.assertEqual([g[f'q{q}']['any_with_room'] for q in range(6)],[0,4,2,3,2,2])
        self.assertEqual([g[f'q{q}']['changes'] for q in range(6)],[17,28,26,22,9,6])
        for field,n in g['all'].items():
            self.assertEqual(sum(g[f'q{q}'][field] for q in range(6)),n)
        for k,c in g.items():
            self.assertEqual(c['no_call']+c['zero_room_only']+c['any_with_room'],c['changes'])
            self.assertEqual(c['first_with_room']+c['later_only'],c['any_with_room'])
            for mode in a.MODES:
                v = r[f'143C/{mode}/{k}']
                self.assertEqual(v,{j:prior['archive'][f'{mode}/{k}'][j] for j in v})
                for name in ('143C','147'):
                    result = r[f'{name}/{mode}/{k}']
                    self.assertLessEqual(result['right_250_with_room'],c['any_with_room'])
                    self.assertLessEqual(result['right_250_with_room'],result['right_250'])
        self.assertEqual([r[f'147/{m}/all']['right_250'] for m in a.MODES],[74,71,72])
        self.assertEqual([r[f'147/{m}/all']['right_250_with_room'] for m in a.MODES],[9,9,9])


if __name__=='__main__':
    unittest.main()
