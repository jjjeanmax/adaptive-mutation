import unittest

import phase_live_use_transition as model
from phase_task_last_writer import Signal, Generation


class TestUseTransition(unittest.TestCase):
    def setUp(self):
        self.prev = Signal(Generation(4, 5, 6), 20)
        self.w = model.Work(Generation(4, 5, 7), 12, 3, 5, 2, 30, 0)
        self.rows = list(model.inputs(self.w, [(1, 2, 3), (4, 5, 6)]))
        self.view = model.capture(self.w, [q*p for i,q,p in self.rows], lambda: 40)

    def evaluate(self, data, at=41):
        return model.forecast(self.w, self.prev, data, at)

    def test_denial_of_previous_completion(self):
        for p in (None, self.prev._replace(observed=30), Signal(Generation(4,6,6),10),
                  Signal(Generation(4,5,5),10), Signal(self.w.task,1)):
            self.assertEqual(model.forecast(self.w,p,self.view,41),model.UNKNOWN)

    def test_cost(self):
        self.assertEqual(self.view.operands,(6,14))
        self.assertEqual(self.evaluate(self.view),(63,1,1,1,1))

    def test_routine_copy_and_different_use(self):
        t = model.capture(self.w,[q for i,q,p in self.rows],lambda: 36)
        self.assertEqual(self.evaluate(t),(63,1,32,32,33))
        self.w = self.w._replace(grant=5)
        self.assertEqual(self.evaluate(t),(63,1,32,1,33))
        self.assertEqual(self.evaluate(self.view)[3],63)

    def test_no_singleton_on_survey_if_purpose_open(self):
        t = model.capture(self.w,[i for i,q,p in self.rows],lambda: 36)
        self.assertEqual(self.evaluate(t),(63,1,8,8,9))

    def test_invalid_operands(self):
        for v in ((), (6,), (6,6), (6,9), (6,14,22), (True,9), (6,14.0), [6,14]):
            self.assertEqual(self.evaluate(self.view._replace(operands=v)),(63,1,63,63,63))

    def test_absence_or_wrong_task(self):
        for t in (None, self.view._replace(task=self.prev.task), self.view._replace(owner=1),
                  self.view._replace(document=1), self.view._replace(revision=True),
                  self.view._replace(observed=30), self.view._replace(observed=42)):
            self.assertEqual(self.evaluate(t),(63,1,63,63,63))

    def test_deadline(self):
        for t in (30, -1, 30 + model.DUE, True):
            self.assertEqual(self.evaluate(self.view,t), model.UNKNOWN)

    def test_zero_effect_still_has_dependencies(self):
        t = model.capture(self.w,[i+(p-p) for i,q,p in self.rows],lambda: 34)
        self.assertEqual(t.operands,(5,13))
        self.assertEqual(self.evaluate(t)[3],63)

    def test_mixed_rows(self):
        with self.assertRaises(ValueError):
            self.rows[0][0]*self.rows[1][1]
        self.assertIsNone(model.capture(self.w,[self.rows[1][0]],lambda: 33))
        self.assertIsNone(model.capture(self.w,[1,4],lambda: 33))

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            list(model.inputs(self.w,[(1,0,False)]))

    def test_bad_work(self):
        for w in (self.w._replace(grant=False), self.w._replace(task=Generation(4,5,7.0)),
                  self.w._replace(document=0),self.w._replace(start=20)):
            self.assertEqual(model.forecast(w,self.prev,self.view,41),model.UNKNOWN)
