import unittest
from random import Random

from phase_claim481b import Race, ORDER, MODES


class ClaimTest(unittest.TestCase):
    def test_contested_and_returned(self):
        rng=Random(481)
        phase,direct,joint=(1,32),(2,8),(3,17)
        with Race() as race:
            for n in range(4):
                for mode in rng.sample(MODES,len(MODES)):
                    x=rng.randint(-500,500)
                    order=rng.sample(ORDER,len(ORDER))
                    result,t=race.run(mode,x,phase,direct,joint,order)
                    first,reader=result['winner'],result['reader']
                    self.assertIn(first,(0,1))
                    self.assertEqual(reader,first if mode=='keep' else 1-first)
                    owner={'lost':None,'silent':first,'outside':first}.get(mode,reader)
                    local=None if mode=='outside' else reader
                    self.assertEqual(result['owner'],owner)
                    self.assertEqual(result['local'],local)
                    self.assertEqual(result['values'],dict.fromkeys(ORDER,x))
                    self.assertEqual(result['masks'],{
                        'first':phase[first],'union':33,
                        'current':33 if owner is None else phase[owner],
                        'direct9':10 if owner is None else direct[owner],
                        'joint':19 if owner is None else joint[owner],
                        'local':33 if local is None else phase[reader],
                        'local9':10 if local is None else direct[reader],
                        'local_joint':19 if local is None else joint[reader]})
                    marks=[t['release'],t['claim']]
                    if mode=='keep':
                        self.assertIsNone(t['return'])
                        self.assertEqual(t['claim'],t['take'])
                    else:
                        marks.append(t['return'])
                    self.assertNotIn('accepted',t)
                    marks.extend((t['take'],t['ready']))
                    self.assertEqual(list(t['steps']),order)
                    for r in order:
                        s=t['steps'][r]
                        if r in ('open','copy'):
                            self.assertEqual(s[0],s[1])
                        marks.extend(s)
                    self.assertEqual(marks,sorted(marks))

    def test_same_history_identical(self):
        with Race() as race:
            for mode in MODES:
                d,_=race.run(mode,0,(33,33),(7,7),(8,8),ORDER[::-1])
                self.assertEqual(d['masks'],dict(first=33,union=33,current=33,direct9=7,joint=8,
                                                 local=33,local9=7,local_joint=8))
                self.assertEqual(d['values'],dict.fromkeys(ORDER,0))

    def test_masks_and_lifecycle(self):
        good=(1,2)
        race=Race()
        with self.assertRaises(RuntimeError):
            race.run('keep',0,good,good,good,ORDER)
        with race:
            for v in [(True,1), (64,1), (1,), (1,0), (1,1,1)]:
                with self.assertRaises(ValueError):
                    race.run('keep',0,good,v,good,ORDER)
            for mode,value,order in [('unknown',1,ORDER),('lost',True,ORDER),
                                     ('keep',2**63,ORDER),('retry',1,ORDER[:-1]),
                                     ('silent',3,ORDER[:-1]+('copy',))]:
                with self.assertRaises(ValueError):
                    race.run(mode,value,good,good,good,order)
            result,_=race.run('silent',7,good,good,good,ORDER)
            self.assertEqual(result['values'],dict.fromkeys(ORDER,7))

    def test_private_receipts(self):
        with Race() as race:
            for x in (11,77,-7,11,0):
                r,_=race.run('retry',x,(1,2),(4,8),(32,16),ORDER)
                for i,pool in enumerate(race.pools):
                    def inspect(db):
                        return db.execute('SELECT worker,number FROM ledger').fetchall()
                    rows=pool.submit(inspect,race.journals[i]).result(5)
                    self.assertEqual(rows,[(i,x)]*len(ORDER) if i==r['reader'] else [])

    def test_control_first_has_no_mask_selection(self):
        from unittest.mock import patch
        import phase_claim481b as module
        observed=[]
        real=module._choose
        def watch(key,pair):
            observed.append(module.now())
            return real(key,pair)
        with Race() as race, patch.object(module,'_choose',watch):
            d,clock=race.run('silent',77,(1,2),(4,8),(16,32),ORDER)
            self.assertNotEqual(d['owner'],d['local'])
            self.assertEqual(len(observed),6)
            for name,stamp in zip(ORDER[4:],observed,strict=True):
                begin,issued,edge,_=clock['steps'][name]
                self.assertLessEqual(begin,stamp)
                self.assertLessEqual(stamp,issued)
                self.assertLessEqual(issued,edge)
            self.assertLessEqual(clock['steps']['copy'][-1],observed[0])


if __name__=='__main__':
    unittest.main()
