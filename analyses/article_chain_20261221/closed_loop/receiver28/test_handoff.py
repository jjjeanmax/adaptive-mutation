from unittest import TestCase

from handoff import replay, BASE, finish, ALL
from workflow_phase_review.test_task_live_object import sample
from workflow_phase_review.task_live_object import estimate


class TestHandoff(TestCase):
    who = ('s','e','u','x')

    def make(self, clock):
        prefix,local = sample()
        msg = estimate(prefix,'x',11,100)
        return finish(msg,self.who,local,'ucell','ucell','ucell',12,50,clock=iter(clock).__next__)

    def test_suspend_inside_decision(self):
        for end in (50,51,530000000):
            self.assertEqual(self.make([14,end]).reason,'expired_during_check')
        for end in (False,0,14.5):
            self.assertEqual(self.make([14,end]).reason,'invalid_clock')

    def test_suspend_after_completion(self):
        token = self.make([14,18])
        for at in (0,True,17,50,51):
            self.assertEqual(list(token.current(self.who,'ucell',active=True,clock=lambda:at)),ALL)
        self.assertEqual(token.current(self.who,'ucell',active=True,clock=lambda:49),('q0',))

    def test_binding_and_liveness(self):
        token = self.make([14,18])
        for who,target,active in [(self.who,'ucell',False),(self.who,'vcell',True),
                                  (('s','e','u','y'),'ucell',True)]:
            self.assertEqual(list(token.current(who,target,active=active,clock=lambda:20)),ALL)

    def test_replay(self):
        for node,expired in [('observed',0),('observed_mtd',1)]:
            self.assertEqual(replay(BASE/node),dict(n=2400,expired_during_check=expired,withheld_at_use=0))
