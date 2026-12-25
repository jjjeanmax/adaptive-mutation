"""Check exact equality to on-demand processing of possible histories."""
from random import Random
import unittest

from phase_request_multi import MultiReceiver
from phase_request_recurrence import ALL, Receiver
from phase_request_series import Link
from test_phase_request_recurrence import fitted, item, put


class TestSeveral(unittest.TestCase):
    def test_orders_prepared_and_retired(self):
        obs = MultiReceiver(*fitted())
        put(obs,0,item(0),item(1,2))
        self.assertEqual(len(obs.alternatives['a']),2)
        put(obs,1,item(2,2),after='b')
        self.assertNotIn('a',obs.alternatives)
        self.assertEqual(obs.begin(2,(item(3),),complete=True),(ALL,))
        self.assertFalse(obs.valid or obs.alternatives or obs.ready)

    def test_stop_clears_all_branches(self):
        obs = MultiReceiver(*fitted())
        put(obs,0,item(0),item(1,2))
        obs.begin(1,(item(2),),complete=True)
        self.assertFalse(obs.finish((Link('3','b'),)))
        self.assertFalse(obs.valid or obs.alternatives or obs.objects)

    def test_random_replay(self):
        model = fitted()
        obs, machine = MultiReceiver(*model), Receiver(*model)
        rng = Random(164)
        widths = set()
        for i in range(160):
            k = str(i%3)
            calls = [item(2*i+j,rng.randrange(3),rng.randrange(6),
                          rng.choice(('GET','POST')),k) for j in range(1+bool(i%4))]
            self.assertEqual(put(obs,i,*calls),put(machine,i,*calls))
            self.assertEqual(obs.paths,machine.paths)
            n = len(obs.paths[k])
            widths.add(n)
            self.assertEqual(k in obs.alternatives,1<n<=4)
        self.assertTrue({1,2,4}<=widths and max(widths)>4)
