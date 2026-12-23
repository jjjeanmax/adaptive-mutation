from copy import deepcopy
from unittest import TestCase

from config41 import PHASES
from workflow_phase_review.task_demand import estimate,agreement


class Attribution(TestCase):
    def setUp(self):
        self.jobs,self.requests = [],[]
        for which in ('a','b'):
            key = ['session','epoch','task'+which,'tx'+which,'1']
            tickets = ['first'+which,'second'+which]
            slots = ['left'+which,'right'+which]
            work = dict(source='inside',field='content',channel=None,
                        page=['k','v'],arg='v',product=['copy','v'])
            self.jobs.append(dict(key=key,tickets=tickets,selected=tickets[0],work=work,started=4,seen=6))
            self.requests.append(dict(key=list(key),slots=slots,tickets=list(tickets),opened=2,
                                      read=8,seen=9,selected=slots[int(which=='b')],reservation='order'+which))

    def predict(self,requests,tick=10,exercise=True):
        return estimate(self.jobs,requests,0,tick,15,exercise=exercise)

    def test_strict_scope(self):
        self.assertEqual(self.predict(self.requests),[['q0'],['q5']])
        for arg in (False,1,None):
            self.assertEqual(self.predict(self.requests,exercise=arg),[['q0','q5']]*2)
        self.assertEqual(self.predict(self.requests,15),[list(PHASES)]*2)

    def test_invalid_key_or_leaked_role(self):
        for i in range(5):
            item = deepcopy(self.requests)
            item[0]['key'][i] += 'X'
            self.assertEqual(self.predict(item),[['q0','q5']]*2)
        self.assertEqual(self.predict(self.requests[::-1]),[['q0','q5']]*2)
        self.requests[0]['label'] = 'q0'
        self.assertEqual(self.predict(self.requests),[['q0','q5']]*2)

    def test_opened_too_late_and_unavailable(self):
        for name,value in [('opened',4),('read',6),('seen',10),('seen',7),('opened',True)]:
            req = deepcopy(self.requests)
            req[0][name] = value
            self.assertEqual(self.predict(req),[['q0','q5']]*2)

    def test_repeated_input(self):
        for field in ('reservation','tickets','slots'):
            req = deepcopy(self.requests)
            req[0][field] = req[1][field]
            self.assertEqual(self.predict(req),[['q0','q5']]*2)
        self.requests[0]['tickets'][1]=self.requests[0]['tickets'][0]
        self.assertEqual(self.predict(self.requests),[['q0','q5']]*2)

    def test_two_distinct_jobs(self):
        self.assertEqual(self.predict([None,self.requests[1]]),[['q0','q5'],['q5']])
        self.jobs[0]['key'][2] = self.jobs[1]['key'][2]
        self.assertEqual(self.predict(self.requests),[list(PHASES)]*2)

    def test_contradiction_retains_both(self):
        self.assertEqual(agreement(['q5'],['q0']),['q0','q5'])
        self.assertEqual(agreement(['q5'],list(PHASES)),list(PHASES))
        self.assertEqual(agreement(['q5'],['q5']),['q5'])
