from itertools import product
import unittest

from phase_request_commit_history import ALL, ARMS, ORDER, History, replay


class CommitHistory(unittest.TestCase):
    def test_exact_policies(self):
        # Exhaust the possible four-operation traces for each fixed policy.
        groups = {}
        for tuples in product(((0,3),(0,5),(3,3),(5,5)),repeat=4):
            for policy in ('always','never','routine'):
                observed = []
                for v,part,lane in ORDER:
                    role,draft = tuples[2*(v-1)+lane]
                    fix = policy=='always' or policy=='routine' and role==0
                    observed.append((draft,0 if fix else draft))
                    key = tuple(observed)
                    groups[key] = groups.get(key,0) | 1<<role
        for obs, roles in groups.items():
            row = replay(obs+(None,)*(8-len(obs)))[len(obs)-1]
            self.assertEqual(row[ARMS.index('session')],roles)

    def test_timing(self):
        steps = [(3,0),(5,5)]*4
        self.assertEqual(replay(steps)[0][4],9)
        self.assertEqual(replay(steps)[1][4],32)
        self.assertEqual(replay(steps)[2][3:],[1,1,9,9])
        self.assertEqual(replay(steps)[4][3:],[9,1,1,9])
        steps[1]=None
        self.assertEqual(replay(steps)[1],[ALL]*len(ARMS))
        self.assertEqual(replay(steps)[2][4],9)

    def test_inconsistent(self):
        for bad in ((0,0),(3,5),(3,False),(8,0),[3,3],(5,0),(3,3)):
            answers = replay([(3,0),(5,5),bad]+[(5,5)]*5)
            self.assertEqual(answers[2:],[[ALL]*len(ARMS)]*6)
        for key in [(1,2,0),(1,1,True),(1,1,1)]:
            obj=History()
            self.assertEqual(obj.append(*key,(3,0)),[ALL]*len(ARMS))
            self.assertEqual(obj.append(1,1,0,(3,0)),[ALL]*len(ARMS))
