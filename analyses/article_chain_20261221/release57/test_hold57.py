from copy import deepcopy
from unittest import TestCase
import run57
from test_history56 import pair
from workflow_phase_review.task_transfer_hold import evaluate


def inputs():
    a,b=pair()
    def envelope(m,x):
        return dict(message=m,hold=dict(scope=m['scope'],before=[1,0],after=x))
    return envelope(a,[1,0]),envelope(b,[0,1])


class HoldTest(TestCase):
    def test_controls(self):
        self.assertEqual(len(run57.grid()),640)
        self.assertIn('guest57.py',run57.pins())
        a,b=inputs()
        self.assertEqual(evaluate(a,b,exercise=True)['answers']['hold'],['q5'])
        self.assertEqual(evaluate(a,b)['answers']['hold'],['q0','q5'])
        self.assertEqual(evaluate(None,b,exercise=True)['answers']['hold'],['q0','q5'])
        self.assertFalse(evaluate(a,b,exercise=True)['automatic_defender_action_authorized'])

    def test_tail_and_shared_fault(self):
        a,b=inputs()
        b['message']['sender']['journal'][-1][1]='cancel'
        self.assertEqual(evaluate(a,b,exercise=True)['answers'],
                         dict(both=['q0'],retained=['q0'],hold=['q5']))
        b['hold']['after'].reverse()
        self.assertEqual(evaluate(a,b,exercise=True)['answers']['hold'],['q0'])

    def test_fallback(self):
        a,b=inputs()
        b['hold']=None
        self.assertEqual(evaluate(a,b,exercise=True)['answers']['hold'],['q5'])
        b['message']['sender']=None
        self.assertEqual(evaluate(a,b,exercise=True)['answers']['hold'],['q0','q5'])

    def test_wrong_movement(self):
        for kind in ('scope','order','bool','first','op','part'):
            a,b=inputs()
            b['message']['sender']=None
            b['hold']=deepcopy(b['hold'])
            if kind=='scope':
                b['hold']['scope']['nonce']='old'
            if kind=='order':
                b['hold']['before']=[0,1]
            if kind=='bool':
                b['hold']['after']=[False,1]
            if kind=='first':
                a['hold']['after']=[0,1]
            if kind=='op':
                b['message']['work']=None
            if kind=='part':
                a['message']['scope']['part']=2
            with self.subTest(kind=kind):
                self.assertGreater(len(evaluate(a,b,exercise=True)['answers']['hold']),1)
