from copy import deepcopy
import unittest

from workflow_phase_review.task_demand_map import assess, SOURCES


class DemandMap(unittest.TestCase):
    def setUp(self):
        self.rows=[]
        self.reqs=[]
        self.frame=dict(rows=self.rows)
        self.answers=[]
        records=[]
        for u in ('x','y'):
            key=['s','ep','task'+u,'tx'+u,'1']
            tickets=['A'+u,'B'+u]
            slots=['l'+u,'r'+u]
            job=dict(key=key,tickets=tickets,selected=tickets[0],started=5,seen=6,
                     work=dict(source='inside',field='content',channel=None,
                               page=['k','v'],arg='v',product=['copy','v']))
            order=dict(key=key,cells=slots,assigned=slots[0],signed=3,seen=4)
            self.rows.append(dict(key=key,order=order,service=job))
            self.reqs.append(dict(key=key,reservation='reserve'+u,slots=slots,opened=2,
                                  tickets=tickets[::-1],read=12,seen=13,selected=slots[int(u=='y')]))
            self.answers.append(dict(key=key,answers=dict(open=['q0','q5'],direct=['q0'],
                                     **{k:['q0'] for k in SOURCES})))
            records.extend(dict(ticket=t,cell=s,seen=8,stamp=7) for t,s in zip(tickets,slots))
        self.frame.update({k:deepcopy(records) for k in SOURCES})

    def call(self,exercise=True,stamp=10):
        return assess([r['service'] for r in self.rows],self.reqs,0,14,20,
                      self.frame,self.answers,stamp,exercise=exercise)

    def test_map(self):
        x=self.call()
        self.assertEqual(x['D'],[['q5'],['q0']])
        self.assertEqual(x['C'],[['q0','q5']]*2)
        self.assertEqual(x['H'],[['q0'],['q5']])
        self.assertEqual(x['T'],x['H'])

    def test_other_path(self):
        self.answers[0]['answers']['direct']=['q5']
        result=self.call()
        self.assertEqual(result['H'][0],result['D'][0])
        self.assertEqual(result['C'][0],result['D'][0])
        self.assertNotEqual(result['T'][0],result['D'][0])

    def test_wrong_version(self):
        self.answers[1]['key']=self.answers[0]['key']
        result=self.call()
        self.assertEqual(result['H'],result['D'])

    def test_unknown(self):
        self.reqs[0]=None
        self.assertEqual(self.call()['H'][0],['q0','q5'])

    def test_late(self):
        for stamp in (12,14,99,7):
            res=self.call(stamp=stamp)
            self.assertEqual(res['H'],res['D'])

    def test_no_assumption(self):
        for flag in (1,False,None):
            for choice in self.call(flag).values():
                self.assertEqual(choice,[['q0','q5']]*2)

    def test_disagree(self):
        a,b=self.frame['header'][:2]
        a['cell'],b['cell']=b['cell'],a['cell']
        self.assertEqual(self.call()['H'][0],self.call()['D'][0])

    def test_slots(self):
        self.reqs[0]['slots']=['other1','other2']
        self.reqs[0]['selected']='other1'
        result=self.call()
        self.assertEqual(result['H'],result['D'])
