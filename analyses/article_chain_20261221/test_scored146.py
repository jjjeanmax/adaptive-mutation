import unittest
from random import Random
import scored146 as s


class Series(unittest.TestCase):
    def test_limit(self):
        for read_at,done,cost,expected in [(3,6,6,(True,True)),(4,6,6,(True,False)),
                                              (5,5,20,(False,False)),
                                              (s.LIMIT,s.LIMIT+1,s.LIMIT+9,(False,False))]:
            self.assertEqual(s.flags([0,cost,2,2,2,read_at,read_at,done,done]),expected)

    def test_bad_trace(self):
        for bad in ([1,10,2,9,3,7,9,8,10],[1,10,2,5,7,6,8,9,10],
                    [1,10,2,5,6,7,8,10,9],[True,10,2,5,6,7,8,9,10]):
            with self.assertRaises(ValueError):
                s.flags(bad)

    def test_equal_tick(self):
        rows = [(0,(0,'a',0,'GET'),('a',200)),(10,(1,'a',1,'POST'),('a',200)),
                (10,(2,'a',1,'GET'),('b',200)),(22,(3,'b',0,'GET'),('b',200))]
        self.assertEqual(list(s.durations(rows,'recorded')),[0,0,10,12])
        self.assertEqual(list(s.durations(rows,'offset')),[0,0,10,12])
        self.assertEqual(list(s.durations(rows,'double')),[0,0,20,24])

    def test_records(self):
        self.assertEqual(s.digest(s.HERE/'times146.json'),s.PIN)
        tape = s.read('times146')
        self.assertEqual(tape['pins'],s.exp.pins())
        self.assertEqual(tape['limits'],s.LIMITS)
        rng = Random(s.exp.SEED)
        count = 0
        for i in range(12):
            for mode in s.exp.MODES:
                for n in s.exp.sizes(mode):
                    a,t,_ = tape['batches'].pop(f'{n}/{mode}/{i}')
                    for m,tm in zip(s.p.unpack(a),s.p.unpack(t),strict=True):
                        self.assertEqual(m[0],m[1])
                        self.assertTrue(m[1]&m[2]==m[1] and m[3]&m[4]==m[3])
                        first = rng.randrange(2)
                        self.assertEqual(first,tm[0])
                        for k in (first,1-first):
                            a = tm[k+1]
                            self.assertEqual(a[0],rng.randrange(2))
                            active,eligible = s.flags(a)
                            self.assertEqual(active,0<a[6]<min(a[7],250000000))
                            self.assertEqual(eligible,active and a[6]+a[2]<a[1])
                        count += 1
        self.assertEqual(count,36528)
        self.assertFalse(tape['batches'])

    def test_accounting(self):
        d = s.read('scored146')
        self.assertEqual(d['trace'],s.PIN)
        self.assertEqual(len(d['stats']),6)
        for tag in d['stats']:
            for name in s.FIELDS:
                self.assertEqual(d['pairs'][tag+'/'+name+'/all']['n'],328)
                for view in ('ordered','primary'):
                    prefix = f'{tag}/{view}/{name}/'
                    cell = d['groups'][prefix+'all']
                    self.assertEqual(cell['n'],6088)
                    self.assertEqual(cell['n'],cell['right']+cell['incorrect_single']+cell['ambiguous'])
                    self.assertTrue(cell['strict']<=cell['before_end']<=cell['right'])
                    for metric in ('right','strict','n','excluded','ambiguous'):
                        for n,k,source in ((6,'q','groups'),(12,'','runs')):
                            self.assertEqual(sum(d[source][prefix+k+str(i)][metric] for i in range(n)),
                                             cell[metric])

    def test_sensitivity(self):
        d = s.read('scored146')
        for k,r in d['sensitivity'].items():
            if '/offset/' in k:
                self.assertEqual(r,d['sensitivity'][k.replace('/offset/','/recorded/')])
                src=d['groups'][k.replace('/offset/','/')]
                self.assertEqual({name:src[name] for name in r},r)
        for k,v in d['comparisons'].items():
            u = d['groups'][k]
            ref = d['groups'][k.replace('/cautious/','/checked/').replace('/expanded/','/conditional/')]
            self.assertEqual(ref['right']-u['right'],v['lost'])
            self.assertEqual(ref['excluded']-u['excluded'],v['saved'])
