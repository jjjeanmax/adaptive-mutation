import unittest

from phase_request_row_receiver import RowKey, observe
from phase_request_sink import Operation, Work, Commission


class BeforeWriteTests(unittest.TestCase):
    def setUp(self):
        self.op = Operation(Work('s','task',2,'r',1,5),'POST')
        self.plan = Commission(self.op,'local',1,90)
        self.row = RowKey(self.op,77,'count')

    def test_plan_cannot_override_actual_receiver(self):
        grant = self.plan._replace(sink='second')
        res = observe(16,self.row,4,self.plan,grant,self.row,'second',5,6,trusted=True)
        self.assertEqual(res,('conflict','match',16,17,17))

    def test_wrong_row_and_task(self):
        other = self.op._replace(work=self.op.work._replace(task='other'))
        for mismatched in (None,self.row._replace(operation=other),self.row._replace(sequence=78),
                           self.row._replace(metric='sum'),self.row._replace(sequence=True)):
            res = observe(16,self.row,4,self.plan,self.plan,mismatched,'local',5,6,trusted=True)
            self.assertEqual(res,('unbound','unbound',16,16,17))

    def test_absence_does_not_confirm_routine(self):
        for evidence in (None,self.plan._replace(expires=6)):
            r = observe(1,self.row,4,self.plan,evidence,self.row,'local',5,6,trusted=True)
            self.assertEqual(r.protected,63)
        r = observe(1,self.row,4,self.plan,self.plan,self.row,'local',5,6,trusted=True)
        self.assertEqual(r.protected,1)

    def test_widening_only(self):
        for mask in range(1,64):
            r = observe(mask,self.row,4,self.plan,self.plan,self.row,'local',5,6,trusted=True)
            self.assertEqual((r.by_holder,r.by_order,r.protected),(mask|1,)*3)
            for trusted in (False,None,1):
                r = observe(mask,self.row,4,self.plan,self.plan,self.row,'local',5,6,trusted=trusted)
                self.assertEqual((r.by_holder,r.by_order),(mask,mask))
