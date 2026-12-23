from copy import deepcopy
from unittest import TestCase

import history56
from test_transfer56 import example
from workflow_phase_review.task_transfer_history import compare


def pair():
    second = example()
    first = deepcopy(second)
    first['scope'].update(part=1,nonce='previous')
    for src in ('sender','receiver'):
        first[src]['journal']=first[src]['journal'][:1]
    return first,second


class RetainedOpeningTest(TestCase):
    def test_retained_opening(self):
        for loss in (None,'sender','receiver'):
            a,b=pair()
            if loss:
                b[loss]=None
            self.assertEqual(compare(a,b,exercise=True)['phases'],['q5'])
            self.assertEqual(compare(a,b)['phases'],['q0','q5'])

    def test_bad_evidence(self):
        for case in ('no_work','task','reused','posting','forged','damaged_first','unseen'):
            a,b=pair()
            if case=='no_work':
                b['work']=None
            if case=='task':
                a['scope']['key'][2]='other'
            if case=='reused':
                b['scope']['nonce']=a['scope']['nonce']
            if case=='posting':
                b['posting']['delta']=[0,0]
            if case=='forged':
                b['sender']['journal'][0][2]='y'
            if case=='damaged_first':
                a['receiver']=None
            if case=='unseen':
                b['gt']='q5'
            self.assertGreater(len(compare(a,b,exercise=True)['phases']),1)

    def test_shared_tail_is_not_detectable_by_the_opening_alone(self):
        a,b=pair()
        self.assertEqual(compare(a,b,exercise=True)['phases'],['q5'])
        b['sender']['journal'][-1][1]='cancel'
        self.assertEqual(compare(a,b,exercise=True)['phases'],['q0'])
        b['receiver']=deepcopy(b['receiver'])
        b['receiver']['journal'][-1][1]='accept'
        self.assertEqual(compare(a,b,exercise=True)['phases'],['q0','q5'])
