from collections import Counter
import unittest

import reference_order146 as o


class BranchChecks(unittest.TestCase):
    def test_equal_clock_different_orders(self):
        registry = (10,10,'GET',True,200)
        ordinary = (10,10,'GET',False,200)
        following = (11,11,'POST',False,200)
        self.assertEqual(o.cut((0,1,'begin_observation'),[registry,ordinary],10,False),0)
        self.assertEqual(o.cut((1,2,'service_observed'),[ordinary,registry,following],10,False),1)

    def test_missing_or_unrecognized_evidence(self):
        a,b = (10,10,'GET',True,200),(10,10,'GET',False,200)
        for transition,rows in [((0,1,'unknown'),[a,b]),
                                ((0,1,'begin_observation'),[b,a]),
                                ((1,2,'service_observed'),[a]),
                                ((3,0,'agent_stopped'),[b,b]),
                                ((2,3,'session_issued'),[(11,11,'POST',False,200)])]:
            with self.assertRaises(ValueError):
                o.cut(transition,rows,10,False)

    def test_censoring_and_stops(self):
        rows = [(10,10,'GET',False,200)]
        self.assertEqual(o.cut((3,4,'authorized_items_received'),rows,10,True),0)
        self.assertEqual(o.cut((3,0,'agent_stopped'),rows,10,False),0)
        with self.assertRaises(ValueError):
            o.cut((3,0,'agent_stopped'),rows,10,True)
        with self.assertRaises(ValueError):
            o.cut((3,4,'authorized_items_received'),rows,10,False)

    def test_ledger_contract(self):
        def event(k):
            return dict(source='http',target='local',occurred_s=0,received_s=0,
                        request_id=k,method='GET',status=200)
        def record(k):
            return dict(actor='agent',time_s=0,status=200,actual_response_binding={'request_id':k})
        run = dict(clock='common_monotonic_in_one_process',
                   timing_plan=dict(repeat_episodes=True),
                   source_status=dict(auth='available',flow='available',http='available'),
                   clients=[record('a'),record('b')],events=[event('a'),event('b')])
        self.assertEqual(len(o.ordered_calls(run)),2)
        run['clients'].reverse()
        with self.assertRaises(ValueError):
            o.ordered_calls(run)
        run['clients'].pop()
        with self.assertRaises(ValueError):
            o.ordered_calls(run)

    def test_primary_unchanged(self):
        data = o.read('reference_order146')
        self.assertEqual(data['trace'],o.digest(o.HERE/'times144.json'))
        self.assertEqual(data['pins'],o.SOURCE)
        for file,pin in data['pins'].items():
            self.assertEqual(o.digest(o.p.LAB/file),pin)
        self.assertEqual(data['counts'],dict(before=98,after=7,outside=8,changes=108,
                                           double_return=10,routine_at_change=33))
        baseline = o.read('scored144')['groups']
        for mode in o.trial.MODES:
            for view in o.VIEWS:
                rows = data['groups']
                stem = f'{mode}/{view}/'
                aggregate = rows[stem+'all']
                self.assertEqual(aggregate['n'],6088)
                for k in ('n','right','excluded','ambiguous'):
                    self.assertEqual(sum(rows[stem+'q'+str(q)][k] for q in range(6)),aggregate[k])
                    if view=='primary':
                        for j in ('all',*(f'q{q}' for q in range(6))):
                            self.assertEqual(rows[stem+j][k],baseline[f'256/{mode}/checked/{j}'][k])
            jumps = data['coincident']
            for k,v in jumps[mode+'/all'].items():
                self.assertEqual(v,sum(jumps[mode+'/'+j][k] for j in ('after','before')))
            self.assertEqual(jumps[mode+'/all']['room'],0)

    def test_sensitivity(self):
        data = o.read('reference_order146')
        for view,s,e in [('primary',5786,87),('strict',5862,11),('ordered',5863,10)]:
            c = data['groups'][f'clean/{view}/all']
            self.assertEqual((c['right'],c['excluded'],c['ambiguous']),(s,e,215))
        jumps = data['coincident']
        self.assertEqual(jumps['clean/before']['prior_right'],77)
        self.assertEqual(jumps['clean/before']['prior_in'],98)
        self.assertEqual(jumps['clean/after']['neither'],3)
        seen = Counter()
        for k,r in data['groups'].items():
            mode,view,phase = k.split('/')
            if view=='ordered' and phase!='all':
                seen[mode] += int(r['logical'])
        self.assertEqual(seen,dict(clean=6,single=5,bursts=4,empty=1))


if __name__=='__main__':
    unittest.main()
