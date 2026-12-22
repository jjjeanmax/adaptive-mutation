"""Exhaustive role coverage over the registered synthetic behaviours."""
from itertools import permutations
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import trial
from workflow_phase_review import test_revision as fixture
sys.path.insert(0,str(Path(trial.base.__file__).parent))
import changed_peer


class TransferTests(unittest.TestCase):
    def test_all_orders_and_behaviours(self):
        for block in range(6):
            for phase in trial.PHASES:
                options = ('key','value') if block in (1,2) and phase=='q0' else (None,)
                for lag in options:
                    job = dict(index=block*81,phase=phase,lag=lag)
                    for a,b,c in permutations(range(3)):
                        coord = fixture.key()
                        rules = trial.Rules(coord)
                        grants = (a,a,a) if block==3 else (a,b,c)
                        for i,g in enumerate(grants,1):
                            k,v = changed_peer.select(job,grants[:i])
                            batch = fixture.packets(coord,i,g,k,v)
                            row = rules.update(i,*batch,i*10+6)
                            self.assertIn(phase,row['expanded']['full'])
                            self.assertIn(phase,row['expanded']['missing'])
                            self.assertEqual(row['allow']['current'],k==v==g)
                            self.assertEqual(row['allow']['cautious'],i!=2 and k==v==g)
                            if i==2:
                                self.assertEqual(row['phases']['cautious'],list(trial.PHASES))
                        wrong = (block==2 and phase=='q0') or (block==4 and phase!='q0')
                        self.assertEqual(phase not in row['phases']['current'],wrong)

    def test_gap_does_not_authorize_unobserved_last_action(self):
        coord = fixture.key()
        rules = trial.Rules(coord)
        for i in (1,2,3):
            batch = fixture.packets(coord,i,i-1,i-1,i-1)
            if i==3:
                batch[-1] = None
            result = rules.update(i,*batch,10*i+6)
        self.assertEqual(result['allow'],dict(open=True,history=False,current=False,cautious=False))
        self.assertTrue(all(v==list(trial.PHASES) for v in result['expanded'].values()))


if __name__=='__main__':
    unittest.main()
