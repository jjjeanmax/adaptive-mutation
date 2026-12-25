"""Verify the frozen public portions of the request experiments without source logs."""
import random
import unittest
from pathlib import Path
import score139 as s
import score139b as b
import score139c as c
import score139d as d
from request139 import read, models, digest, HERE, LAB, unpack


class RequestEvidence(unittest.TestCase):
    def test_owner_checkpoint(self):
        import score139f as f
        data = read('result139f')
        self.assertEqual(data['pins'],[f.PIN,digest(Path(f.__file__)),b.PIN])
        tape = s.tape()
        times = f.packets()
        rng = random.Random(f.trial.SEED)
        for size in ('1','256'):
            stale = missed = n = 0
            for i in range(12):
                rows = unpack(times[f'{size}/{i}'])
                pred = s.decode(tape[f'r08b/clean/{i}'],0,len(rows))
                for row,pair in zip(rows,pred,strict=True):
                    f.audit(row,rng.getrandbits(1),pair[1])
                    n += 1
                    stale += row[6]!=63 and row[5]>=row[2]
                    missed += not row[4]
            x = data['timing'][size]['counts']['all']
            self.assertEqual((n,stale,missed),(6088,0,x['miss']))
            self.assertEqual(x['n'],x['right']+x['excluded']+x['unknown'])
            self.assertLessEqual(x['paired'],x['right'])

    def test_exact_routine_calls(self):
        import work139e as work
        data = work.score()
        self.assertEqual(s.p.pack(data),s.p.pack(read('result139e')))
        for width,miss,call,name,before,after in data['calls']:
            self.assertIn(int(call.request),range(12,16))
            self.assertEqual(call.resource,int(call.request)%width)
            self.assertEqual(after,before|1)
        for q in (0,2,4):
            self.assertEqual(data['counts'][f'run/match/{q}']['removed'],0)

    def test_population(self):
        models()
        data = read('result139')
        self.assertEqual(data['source'],digest(Path(s.__file__)))
        self.assertEqual(data['predictions'],s.PIN)
        rows = s.tape()
        self.assertEqual(len(rows),288)
        for group,n in [('test/clean',36),('r06/clean',216),
                        ('r08b/clean',12),('r08b/single',12),('r08b/bursts',12)]:
            parts = [rows[f'{group}/{i}'] for i in range(n)]
            self.assertEqual(sum(r[0] for r in parts),data['unassigned'][group.split('/')[0]])
            seq = [item for r in parts for item in s.decode(r,r[0],len(unpack(r[2])))]
            for k in ('base','run'):
                cell = data['counts'][k][group+'/all']
                self.assertEqual(len(seq),cell['n'])
                for z in cell:
                    self.assertEqual(cell[z],sum(data['counts'][k][group+'/phase/'+str(i)][z] for i in range(6)))
            self.assertEqual(sum(x!=y for x,y in seq),data['changes'][group+'/all']['changed'])

    def test_seal_and_clock(self):
        report = read('result139b')
        self.assertEqual(report['pins'],[b.PIN,digest(Path(b.__file__)),digest(LAB/'phase_request_routine.py')])
        self.assertEqual(report['controls'],b.matched_control())
        times = b.packets()
        tape = s.tape()
        rng = random.Random(b.trial.SEED)
        for size in ('1','256'):
            for i in range(12):
                seq = unpack(times[f'{size}/{i}'])
                for row,pair in zip(seq,s.decode(tape[f'r08b/clean/{i}'],0,len(seq)),strict=True):
                    b.audit(row,pair[1],rng.getrandbits(1))
        with self.assertRaises((ValueError,AssertionError)):
            b.audit([1,25,30,4,3,7,1,1],1,1)

    def test_preserved_estimates(self):
        tape = s.tape()
        for module,field,order in ((c,'timing',('1','256')),(d,'repetitions',('0','1','2'))):
            times = module.packets()
            report = read('result139'+module.__name__[-1])
            self.assertEqual(report['pins'][:2],[module.PIN,digest(Path(module.__file__))])
            for group in order:
                for i in range(12):
                    seq,updates = map(unpack,times[f'{group}/{i}'])
                    self.assertTrue(updates)
                    for row,pair in zip(seq,s.decode(tape[f'r08b/clean/{i}'],0,len(seq)),strict=True):
                        self.assertEqual(row[2][2],pair[1])
                        self.assertEqual(row[3][2],pair[1])
                        self.assertEqual(sorted(row[0]),[0,1,2])
                        self.assertTrue(all(0<=dt<end for end,dt,_ in row[2:]))
                for row in report[field][group]['counts'].values():
                    self.assertLessEqual(row['queued'],row['paired'])
                    self.assertLessEqual(row['paired'],row['right'])
                    self.assertLessEqual(row['right']+row['excluded'],row['n'])
        self.assertEqual(read('result139c')['equal'],18264)
        self.assertEqual(read('result139d')['pins'][2],digest(Path(c.__file__)))

    def test_eligibility(self):
        x = read('result139')['counts']['run']
        self.assertEqual(x['r08b/clean/phase/2']['excluded'],25)
        self.assertEqual(x['r08b/clean/inner/2']['right'],380)
        self.assertEqual(x['r08b/clean/change_1_2_by_order']['right'],25)
        self.assertEqual(x['r08b/clean/phase/5']['unknown'],12)
        self.assertEqual(read('result139b')['controls']['run/match']['ambiguous'],12)
        self.assertEqual(read('result139b')['controls']['run/lost']['excluded'],12)
