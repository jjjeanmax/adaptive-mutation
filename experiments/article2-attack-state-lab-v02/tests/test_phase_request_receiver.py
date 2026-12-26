import unittest

from phase_request_receiver import Receiver, compatible
from test_phase_request_once import WORK, VALUE, ALL


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        self.items = {'a':[], 'b':[]}
        self.owner = Receiver(WORK,10,'a',self.items)

    def test_equal_but_distinct_sink_does_not_match(self):
        self.assertEqual(self.items['a'],self.items['b'])
        v = self.owner.sample(WORK,self.items['b'],VALUE,25,26)
        self.assertEqual(v,('conflict',3,'sampled'))

    def test_absence_proves_no_phase(self):
        self.assertEqual(self.owner.sample(WORK,None,VALUE,25,26),('unknown',ALL,'unbound'))
        self.assertEqual(self.owner.sample(WORK,self.items['a'],VALUE,30,31).forecast,'closed')

    def test_other_version(self):
        self.assertEqual(self.owner.sample(WORK._replace(version=2),self.items['a'],
                                           VALUE,25,26),('unknown',ALL,'unbound'))

    def test_stale_forecast_cannot_block_new_destination_observation(self):
        value = VALUE._replace(work=WORK._replace(version=7))
        self.assertEqual(self.owner.sample(WORK,self.items['b'],value,25,26),
                         ('conflict',ALL,'unbound'))

    def test_missing_phase_and_end(self):
        self.assertEqual(self.owner.sample(WORK,self.items['a'],None,25,26),
                         ('match',ALL,'missing'))
        self.owner.close()
        self.assertEqual(self.owner.sample(WORK,self.items['a'],VALUE,28,29).forecast,'closed')

    def test_registration_cannot_alias(self):
        with self.assertRaises(ValueError):
            Receiver(WORK,10,'a',dict.fromkeys(('a','b'),[]))

    def test_snapshot_keeps_registration(self):
        self.items['a'] = []
        self.assertEqual(self.owner.sample(WORK,self.items['a'],VALUE,25,26).relation,'unknown')

    def test_no_narrowing(self):
        for x in range(1,64):
            for relation in ('match','conflict','unknown'):
                self.assertEqual(compatible(x,relation)&x,x)
