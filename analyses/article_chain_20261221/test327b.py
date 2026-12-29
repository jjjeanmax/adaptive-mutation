"""Only fabricated issue records."""
from copy import deepcopy
from dataclasses import replace
import unittest

from capture327b import Call, GET, NEW, EDIT, ADD, predict
from score327b import classify, pairs


def event(who,t,op,response,**extra):
    args = dict(project_id='p',issue_id='i',sender=who,**extra)
    return Call(who,who,t,t,op,args,0,t+1,t+1,False,t,response,args)


class TestAssignments(unittest.TestCase):
    def setUp(self):
        self.body = dict(project_id='p',id='i',assignee='reader',created_by='creator')
        self.issue = event('creator',1,NEW,self.body,assignee='reader')
        self.view = event('reader',5,GET,dict(self.body,comments=[]))
        self.peer = event('peer',6,GET,dict(self.body,comments=[]))
        self.post = event('reader',9,ADD,dict(id='new',issue_id='i',body='sample',
                                              username='reader',user='reader'),body='sample')
        self.watch = event('other',13,GET,dict(self.body,comments=[self.post.data]))
        self.log = [self.issue,self.view,self.peer,self.post,self.watch]

    def test_prefix(self):
        self.assertEqual(predict(self.view,self.log)[0],(0,1,1,0))
        blank = replace(self.view,code=None,data=None)
        self.assertEqual(predict(blank,[self.issue]),predict(self.view,self.log))
        for bad in (replace(self.issue,nt=5),replace(self.issue,ns=5),replace(self.issue,task='reader'),
                    replace(self.issue,tied=True),replace(self.issue,client=dict(assignee='else'))):
            self.assertEqual(predict(blank,[bad])[0],(0,0,0,0))

    def test_edit_invalidates(self):
        edit = event('creator',3,EDIT,self.body)
        self.assertIsNone(predict(self.view,[self.issue,edit])[1])
        self.assertIsNotNone(predict(self.view,[self.issue,replace(edit,ns=5)])[1])

    def test_independent_observation(self):
        yes,no = classify(self.view,self.log),classify(self.peer,self.log)
        self.assertEqual((yes[0],no[0]),(1,0))
        self.assertEqual(yes[1],no[1])
        self.assertEqual(classify(self.view,self.log[:-1]),'no_witness')
        self.assertEqual(classify(self.view,self.log[:-1]+[replace(self.watch,who='reader')]),'no_witness')

    def test_exact_message_and_version(self):
        bad = deepcopy(self.watch)
        bad.data['comments'][0]['body'] = 'edited'
        self.assertEqual(classify(self.view,self.log[:-1]+[bad]),'post_not_seen')
        bad.data['assignee'] = 'someone'
        self.assertEqual(classify(self.view,self.log[:-1]+[bad]),'revision_changed')

    def test_pair(self):
        rows = [(i,'same',truth,predict(v,self.log)[0],'key','match')
                for i,(v,truth) in enumerate(((self.view,1),(self.peer,0)))]
        self.assertEqual(pairs(rows)['one_recipient']['both_right']['assignee'],1)
        self.assertEqual(pairs(rows[:1])['all']['n'],0)


if __name__ == '__main__':
    unittest.main()
