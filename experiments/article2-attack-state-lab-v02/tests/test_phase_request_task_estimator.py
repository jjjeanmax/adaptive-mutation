"""One passive integrated caller. Never return an empty decision."""
import unittest
from phase_request_task_estimator import TaskEstimator,Estimate
from phase_request_service_history import Context, descriptions
from phase_request_series import Link
from test_phase_request_omission_ready import trained
from test_phase_request_recurrence import item


def owner(table=None):
    return TaskEstimator(('s','t',1),table or {},*trained(True)[:3],(100,)*5)


class IntegratedTest(unittest.TestCase):
    def test_bad_order_keeps_unknown(self):
        h = owner()
        self.assertFalse(h.close((),1,{},verified=True))
        h.begin(5,(item(0),),complete=True)
        self.assertEqual(h.issue(6,{}),(Estimate(),))
        self.assertFalse(h.valid)

    def test_unverified_closure_and_second_issue(self):
        for mode in ('missing','double'):
            h = owner()
            h.begin(1,(item(0),),complete=True)
            self.assertEqual(len(h.issue(2,{})),1)
            if mode=='missing':
                self.assertFalse(h.close((Link('0','a'),),3,{'0':200},verified=False))
            else:
                self.assertEqual(h.issue(3,{}),(Estimate(),))
            self.assertFalse(h.valid)

    def test_wrong_code_map_is_not_a_valid_closure(self):
        h = owner()
        h.begin(1,(item(0),),complete=True)
        h.issue(2,{})
        self.assertFalse(h.close((Link('0','a'),),3,{'foreign':200},verified=True))

    def test_missing_status_is_not_a_termination(self):
        h = owner()
        for j in range(10):
            h.begin(j*4,(item(j),),complete=True)
            result, = h.issue(j*4+1,{})
            self.assertEqual(result.candidate,result.preference)
            self.assertTrue(h.close((Link(str(j),'a'),),j*4+2,{},verified=True))
            self.assertTrue(h.valid)

    def test_bad_table(self):
        ctx = Context('GET',(('GET',200,True),)*2)
        with self.assertRaises(ValueError):
            owner({k:(3,1,1,1) for k in descriptions(ctx)})
