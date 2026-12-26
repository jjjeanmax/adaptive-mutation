import unittest

from phase_request_once import Work, AtUse, Receipt, ALL, LIMIT


WORK = Work('a','job',1,'r',0,1)
VALUE = Receipt(WORK,10,20,2)


class AtUseTest(unittest.TestCase):
    def test_end_without_message(self):
        item = AtUse(WORK,10)
        item.close()
        self.assertEqual(item.sample(VALUE,30,31),(ALL,'closed'))

    def test_missing_does_not_allow_late_use(self):
        item = AtUse(WORK,10)
        self.assertEqual(item.sample(None,30,31),(ALL,'missing'))
        self.assertEqual(item.sample(VALUE,50,51),(ALL,'closed'))

    def test_exact_binding(self):
        for name,val in zip(Work._fields,('other','other',2,'z',1,0)):
            item = AtUse(WORK,10)
            other = WORK._replace(**{name:val})
            self.assertEqual(item.sample(VALUE._replace(work=other),30,31),(ALL,'unbound'))
        for change in (dict(opened=11),dict(phases=0),dict(phases=True),dict(phases=64)):
            self.assertEqual(AtUse(WORK,10).sample(VALUE._replace(**change),30,31),(ALL,'unbound'))

    def test_strict_order_budget_and_clock_margin(self):
        for start,end in ((20,21),(19,25),(24,23),(25,LIMIT+10)):
            self.assertEqual(AtUse(WORK,10).sample(VALUE,start,end),(ALL,'outside'))
        self.assertEqual(AtUse(WORK,10,margin=5).sample(VALUE,31,32),(ALL,'outside'))
        self.assertEqual(AtUse(WORK,10,margin=4).sample(VALUE,29,30),(2,'sampled'))

    def test_one_shot(self):
        owner = AtUse(WORK,10)
        self.assertEqual(owner.sample(VALUE,30,31),(2,'sampled'))
        self.assertEqual(owner.sample(VALUE,40,41),(ALL,'closed'))
        self.assertEqual(AtUse(WORK,10).sample(VALUE._replace(phases=3),30,31),(3,'sampled'))
