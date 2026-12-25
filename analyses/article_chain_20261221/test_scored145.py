import unittest
from random import Random
import scored145 as s


class Receipts(unittest.TestCase):
    def test_strict(self):
        for raw,watched,limit,expected in [(15,12,15,(True,True,True)),
                                            (10,12,15,(True,True,False)),
                                            (12,10,15,(True,False,True)),
                                            (15,15,10,(False,False,False))]:
            self.assertEqual(s.decisions(0,([1,2,3,4],5,7,10,limit,20),raw,watched),expected)
        self.assertEqual(s.decisions(1,([2,1,3,4],10,7,10,15,20),15,15),(False,)*3)
        self.assertEqual(s.decisions(0,([1,2,3,4],1,2,s.LIMIT,s.LIMIT+1,s.LIMIT+2),
                                     s.LIMIT+3,s.LIMIT+3),(False,)*3)

    def test_corrupt(self):
        for row in [([1,3,2,4],1,2,3,4,5),([1,2,3,4],2,1,3,4,5),
                    ([1,2,3,4],True,2,3,4,5),([1,2,3,4],1,2,3,5,4)]:
            with self.assertRaises(ValueError):
                s.decisions(0,row,12,14)

    def test_pins(self):
        self.assertEqual(s.digest(s.HERE/'times145.json'),s.PIN)
        self.assertEqual(s.read('times145')['pins'],s.trial.pins())
        self.assertEqual(s.read('scored145')['trace'],s.PIN)

    def test_tape_without_labels(self):
        tape = s.read('times145')['batches']
        rng = Random(s.trial.SEED)
        count = 0
        for i in range(12):
            for mode in s.trial.MODES:
                for n in s.trial.SIZES:
                    a,t,_ = tape.pop(f'{n}/{mode}/{i}')
                    for masks,times in zip(s.p.unpack(a),s.p.unpack(t),strict=True):
                        self.assertEqual(masks[2],[63,63,8,63,63,63])
                        self.assertEqual(masks[0],masks[1])
                        self.assertEqual(masks[0][0],masks[0][1])
                        order = [0,1,2,3]
                        rng.shuffle(order)
                        self.assertEqual(times[0],order)
                        self.assertEqual(times[2][0],[1,4])
                        for k in range(2):
                            self.assertTrue(s.decisions(k,times[3+k],times[1],times[2][3])[0])
                        count += 1
        self.assertEqual(tape,{})
        self.assertEqual(count,48704)

    def test_scope_and_counts(self):
        d = s.read('scored145')
        for tag,stats in d['counts'].items():
            self.assertEqual(stats['agree'],6088)
            for way in s.WAYS:
                key = tag+'/'+way+'/'
                cell = d['groups'][key+'all']
                self.assertEqual(cell['n'],6088)
                self.assertEqual(d['pairs'][key+'all']['n'],328)
                for name in ('n','strict','right','excluded','wrong_single','ambiguous'):
                    for source,prefix,limit in [('groups','q',6),('runs','',12)]:
                        self.assertEqual(sum(d[source][key+prefix+str(j)][name] for j in range(limit)),
                                         cell[name])
                self.assertEqual(cell['right']+cell['wrong_single']+cell['ambiguous'],6088)
                self.assertLessEqual(cell['strict'],cell['active'])
                self.assertLessEqual(cell['strict'],cell['strict_eligible'])

    def test_local_engine(self):
        try:
            import apsw
        except ModuleNotFoundError:
            self.skipTest('APSW only needed for fresh local execution')
        from contextlib import closing
        with closing(apsw.Connection(':memory:')) as a, closing(apsw.Connection(':memory:')) as b:
            _,e = s.trial.setup(apsw,a,b)
            for n in s.trial.SIZES:
                self.assertEqual(s.trial.probe(e,n,s.trial.Query('r','s',0,'GET'),0),
                                 (63,63,8,63,63,63))
