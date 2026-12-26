"""Audit only the frozen public masks, aggregate scores and local clocks."""
import unittest
import score206 as a
import score206b as b
from score206 import t
from score205b import m


class DeliveryTests(unittest.TestCase):
    def test_strict_window_and_uncertainty(self):
        rows = [(1,1,None,0),(2,5,None,1),(4,7,None,2),(4,5,None,3)]
        data = [1,2,6,3]
        c = a.results(data,rows,{1},[(1,0,1,None)],
                      [a.LIMIT-1,a.LIMIT,12,16],data)
        self.assertEqual(c['all']['correct'],2)
        self.assertEqual(c['all']['correct_250'],1)
        self.assertEqual(c['all']['past_label_possible'],1)
        self.assertEqual(c['pairs']['correct_250'],0)
        self.assertEqual(c['first_q1']['before_250'],0)
        self.assertEqual(c['all']['uncertain'],2)
        self.assertEqual(c['all']['excluded'],1)

    def test_malformed_packets(self):
        p = t.encode(6,7,9,[1,63])
        self.assertEqual(t.accept(p,6,7,9),bytes([1,63]))
        for data in (b'',p[:-1],p+b' ',p[:-1]+bytes([64]),p[:-1]+bytes([0]),
                     t.encode(6,7,9,[])):
            with self.assertRaises(ValueError):
                t.accept(data,6,7,9)
        for args in [(7,7,9),(6,6,9),(6,7,8)]:
            with self.assertRaises(ValueError):
                t.accept(p,*args)

    def test_receipt_is_not_the_time_of_closure(self):
        v = [3,5]
        packet = t.encode(8,0,0,v)
        groups = [(1,[(0,None,None),(1,None,None)])]
        row = dict(origin=10,finished=60,received=a.v.m.p.coded(v),
                   packets=t.sha256(packet).hexdigest())
        def measure(*stamps,job=8):
            return a.verify_times(dict(row,trace=t.coded([stamps])),job,groups,v)
        self.assertEqual(measure(1,2,5,39,4,7)[0],[6,6])
        self.assertEqual(measure(1,2,5,9,21,25)[0],[24,24])
        for bad in [(1,2,3,4,1,7),(1,2,3,4,9,6),(1,2,3,4,9,51)]:
            with self.assertRaises(ValueError):
                measure(*bad)
        with self.assertRaises(ValueError):
            measure(1,2,5,9,21,25,job=7)

    def test_future_and_current_closure_do_not_change_prefix(self):
        models = t.p.build()
        def execute(codes):
            rows,groups,instants,receipts = [],[],[],{}
            for i,code in enumerate(codes):
                rid = str(i)
                tick = 100*(i+1)
                x = m.Intake(m.Query(rid,'s',0,'GET'),0)
                groups.append((tick,((i,x,m.Link(rid,'s')),)))
                instants.append(tick)
                receipts[rid] = t.p.Completed(a.v.m.p.SCOPE,rid,'s','s',code,tick+1)
                rows.append((None,None,(None,code)))
            data = (rows,groups,instants,receipts)
            result = t.p.replay(models,data,[False]*len(codes),'pair')
            return a.predictions(result,len(codes))
        self.assertEqual(execute([200,401]),execute([200,200,401])[:2])


class SealedTests(unittest.TestCase):
    def test_stream_and_reference_consistency(self):
        jobs,times,previous = a.verified()
        scores = a.c.read('score206')
        self.assertEqual((len(jobs),len(previous)),(168,96))
        total = count = 0
        for key,row in jobs.items():
            n = scores['by_run'][key]['all']['n']
            out = a.predictions(row,n,previous.get(key),key.endswith('/shared'))
            self.assertEqual(times[key]['received'],a.v.m.p.coded(out))
            total += n
            count += n if key in previous else 0
        self.assertEqual((total,count),(85232,48704))
        self.assertIsNone(scores['independent_corporate'])
        self.assertIsNone(scores['real_operation_use'])
        self.assertEqual(scores['archive']['all']['strict_ceiling'],400)

    def test_pooled_gate_does_not_imply_per_run_gate(self):
        data = a.c.read('score206')
        def passes(row):
            return 5*row['correct'] >= 4*row['n'] > 0 and 20*row['excluded'] <= row['n']

        for mode,expected in [('single',[12,6,8,6,2,4]),('bursts',[12,6,7,8,1,4])]:
            summary = data['counts'][mode+'/pair']
            for i,n in enumerate([12,8,8,8,4,4]):
                key = f'q{i}'
                rows = [r[key] for name,r in data['by_run'].items()
                        if name.startswith(mode+'/') and name.endswith('/pair') and key in r]
                self.assertEqual(len(rows),n)
                self.assertTrue(passes(summary[key]))
                self.assertEqual(sum(map(passes,rows)),expected[i])
                for field in ('n','excluded','correct','uncertain'):
                    self.assertEqual(sum(r[field] for r in rows),summary[key][field])
            self.assertEqual(summary['first_q1']['correct'],0)
            self.assertEqual(summary['first_q1']['n'],28)
            self.assertEqual(sum(summary[f'first_q{i}']['past_label_possible']
                                 for i in range(2,6)),7)

    def test_scope_and_controls_of_length_study(self):
        self.assertEqual(b.digest(b.HERE/'sealed206b.json'),b.FROZEN)
        raw = b.c.read('sealed206b')
        data = b.c.read('score206b')
        self.assertEqual(raw['pins'],b.b.pins())
        self.assertEqual(len(raw['jobs']),624)
        self.assertEqual(data['control'],b.control(raw['control']))
        self.assertIsNone(data['timing'])
        for veto in ('0','1'):
            for case,excluded in [('hidden',0),('service',0),('related',192),('all',192)]:
                self.assertEqual(data['control'][f'{veto}/{case}/1']['excluded'],excluded)
            for mode in ('single','bursts'):
                for lost in ('0','1'):
                    tag = f'{mode}/{lost}/{veto}'
                    for case in ('service','recipient'):
                        table = data['counts'][f'{tag}/{case}']
                        self.assertEqual(table['all']['changed'],0)
                        self.assertEqual(table['first_q1']['correct'],0)
                        self.assertGreater(table['service']['selected'],0)
        self.assertEqual(data['counts']['single/0/1/length']['q1']['correct'],597)
