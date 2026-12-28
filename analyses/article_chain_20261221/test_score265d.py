import unittest

from score265d import FIELDS, evaluate, passed
from stages265d import stages


class InWorkChecks(unittest.TestCase):
    def setUp(self):
        self.row = [80,90,100,110,1,10,20,78,11,12,13,14,24,30,40,120,2,12,1024,8,8,8,1]
        self.old = [80,90,1,15,20,73,11,12,13,14,25,30,41,90,8,8,8,1]

    def read(self, prior=70):
        return evaluate(self.row,self.old,prior,3)

    def test_strict_at_each_current_boundary(self):
        self.assertEqual(self.read()['strict'],1)
        for k in (0,1,2,3,7):
            saved = self.row[k]
            self.row[k] = self.row[14]
            self.assertEqual(self.read()['on_time'],0)
            self.row[k] = saved
        self.assertEqual(self.read(40)['strict'],0)
        self.assertEqual(self.read(40)['on_time'],1)

    def test_previous_work_can_start_later_or_finish_earlier(self):
        self.assertEqual(self.read()['shared_now'],1)
        self.old[3] = 40
        self.assertEqual(self.read()['shared_now'],0)
        self.assertEqual(self.read()['shared_old'],1)
        self.old[3], self.old[5] = 15,40
        self.assertEqual(self.read()['shared_now'],0)
        self.assertEqual(self.read()['strict'],1)

    def test_late_answer_audited_only(self):
        self.row[12],self.row[-2],self.row[-1] = 90,63,0
        out = self.read()
        self.assertEqual((out['correct'],out['late_correct'],out['eligible'],out['strict']),(1,1,0,0))
        self.assertEqual(stages(self.row,70),(True,True,True,False,False))

    def test_tied_clocks(self):
        self.row[12] = self.row[8]
        self.assertEqual(self.read()['eligible'],0)
        self.assertFalse(stages(self.row,70)[-1])
        self.assertEqual(stages(self.row,20)[:3],(True,True,False))

    def test_unresolved_and_wrong_are_separate(self):
        self.row[19:22] = [63]*3
        self.assertEqual((self.read()['strict'],self.read()['accepted_excluded']),(0,0))
        self.row[19:22] = [4]*3
        self.assertEqual((self.read()['strict'],self.read()['accepted_excluded']),(0,1))

    def test_gate_is_joint_and_cannot_pool_phases(self):
        cell = dict(n=20,excluded=1,accepted_excluded=1,**dict.fromkeys(FIELDS,16))
        runs = [[cell.copy() for _ in range(6)] for i in range(4)]
        self.assertEqual(passed(runs)['strict'],4)
        runs[0][5]['accepted_excluded'] = 2
        runs[1][2]['excluded'] = 2
        runs[2][4]['strict'] = 15
        self.assertEqual(passed(runs)['strict'],1)
        self.assertEqual(passed(runs)['on_time'],2)
