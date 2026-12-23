"""Unit tests; no production labels imported."""
from copy import deepcopy
from dataclasses import replace
import sys
import unittest
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parents[3]/'experiments'/'article2-attack-state-lab-v02'))
sys.path.insert(0,str(HERE))
from workflow_phase_review.task_release_context import ReleaseTask, PHASES, observe
from review61 import REGISTRY, assess_one, approval_cut, methods, ns, parallel_cut


class Witness(unittest.TestCase):
    def setUp(self):
        self.task=ReleaseTask('project','lib','main','a'*40,10,1,20,6)
        self.review=dict(head='b'*40,at_ns=2,received_ns=4,actor=5,self_review=False,state='APPROVED')
        self.pr=dict(sha=self.task.revision,project='project',branch='main',head='b'*40,
                     number=33,merged_ns=3,received_ns=4,reviews=[self.review])
        self.entry=dict(registry=REGISTRY,product='lib',project='project',revision=self.task.revision,
                        record=3,run=12,created_ns=1,received_ns=4)

    def see(self,now=6,other=None,rows=None):
        data=dict(commit=self.task.revision,links=[self.pr])
        r=observe(self.task,other or self.task,now,data,[self.entry] if rows is None else rows,
                  registry=REGISTRY,branch='main')
        self.assertEqual(r['phases'],list(PHASES))
        self.assertFalse(r['automatic_defender_action_authorized'])
        return r

    def test_strict_delivery(self):
        for t in (3,4):
            self.assertEqual(self.see(t)['review'],'unobserved')
            self.assertEqual(self.see(t)['records'],[])
        self.assertEqual(self.see(5)['review'],'exact_review')
        self.assertEqual(self.see(5)['records'],[3])
        self.review['received_ns']=6
        self.assertEqual(self.see()['review'],'merged')

    def test_foreign_task(self):
        for key,v in (('attempt',2),('job',21),('step',7),('product','other'),('revision','b'*40),
                      ('project','other'),('run',21),('branch','dev'),('attempt',True)):
            r=self.see(other=replace(self.task,**{key:v}))
            self.assertEqual(r['binding'],'unresolved')
            self.assertFalse(r['records'])

    def test_another_registry(self):
        for k,v in (('run',10),('revision','c'*40),('registry','other'),('project','other'),
                    ('product','other'),('received_ns',7),('record',False)):
            self.assertFalse(self.see(rows=[dict(self.entry,**{k:v})])['records'])
        self.assertEqual(self.see(rows=[self.entry,self.entry])['records'],[3])
        self.assertEqual(self.see(rows=[self.entry,dict(self.entry,run=20)])['revision'],'invalid')

    def test_wrong_version_and_irrelevant_reviewer(self):
        self.review['head']='c'*40
        self.assertEqual(self.see()['review'],'older_review')
        self.review['self_review']=True
        self.assertEqual(self.see()['review'],'merged')
        self.pr['sha']='c'*40
        self.assertEqual(self.see()['review'],'invalid')

    def test_lengths_and_timestamp(self):
        self.pr['merged_ns']=2
        self.assertEqual(self.see()['review'],'merged')
        self.pr['merged_ns']=8
        self.assertEqual(self.see()['review'],'invalid')
        self.assertEqual(self.see(now=True)['binding'],'unresolved')
        self.assertEqual(self.see(rows=[])['records'],[])

    def test_order_and_revocation(self):
        for key,want in [('DISMISSED','merged'),('CHANGES_REQUESTED','contested')]:
            e=dict(self.review,state=key,at_ns=4,received_ns=5)
            self.pr['reviews']=[e,self.review]
            self.assertEqual(self.see(5)['review'],'exact_review')
            self.assertEqual(self.see()['review'],want)
            self.pr['reviews'].reverse()
            self.assertEqual(self.see()['review'],want)
        self.pr['reviews']=[self.review,dict(self.review,state='DISMISSED')]
        self.assertEqual(self.see()['review'],'ambiguous')

    def test_no_truth_field(self):
        self.entry['phase']='q0'
        self.review['incident']=True
        self.assertEqual(self.see()['review'],'invalid')
        self.assertEqual(self.see()['revision'],'invalid')

    def test_same_revision_repeated(self):
        a=self.see()
        self.task=replace(self.task,job=77,run=99)
        b=self.see()
        self.assertEqual(a,b)
        self.assertEqual(a['records'],[3])

    def test_no_historical_delivery(self):
        self.assertEqual(parallel_cut([{}],None),[])
        self.assertIsNone(approval_cut({},None))
        self.assertFalse(methods({'linked':True,'views':{'recorded':dict(review='unobserved',records=[])}},
                                 'recorded'))

    def test_task_ambiguous(self):
        r=dict(package='tensorlake-native-win32-x64',version='0.5.0',registered='unknown',
               run=2,attempt=1,branch='refs/heads/main',commit='a'*40)
        j=dict(name='Publish native package (win32-x64)',branch='main',commit='b'*40)
        runs={(2,1):dict(jobs=[j])}
        self.assertEqual(assess_one(r,runs,{},{}).get('reason'),'revision_disagreement')
        runs[2,1]['jobs'].append(deepcopy(j))
        self.assertEqual(assess_one(r,runs,{},{}).get('reason'),'job_not_unique')

    def test_strict_precision(self):
        doc=[dict(at='2026-10-01T22:00:00.000001Z',product='lib',record=1,
                  link=dict(provider='github',repository='project',sha='a'*40,run_id='12'))]
        t=ns('2026-10-01T22:01:00Z')
        self.assertEqual(self.see(t,rows=parallel_cut(doc,(60,0)))['records'],[])
        self.assertEqual(self.see(t+2000,rows=parallel_cut(doc,(60,0)))['records'],[1])
        self.assertEqual(self.see(t+2000,rows=parallel_cut(doc,(60,5)))['records'],[])
