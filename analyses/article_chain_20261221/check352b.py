"""Small, in-memory causal checks. No transcript or identity is needed."""
from pathlib import Path
import json
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture352b as b
from capture352b import t


def call(n,op,args,data):
    name = 'gitlab.'+op
    return [dict(role='assistant',calls=json.dumps([
        dict(id=str(n),function=dict(name=name,arguments=args))])),
        dict(role='tool',op=name,token=str(n),output=json.dumps(data))]


class Early(unittest.TestCase):
    def setUp(self):
        self.x = dict(iid=1,web_url='https://example.org/a/-/merge_requests/1',sha='a'*40)
        self.e = [t.Call(1,1,'list_mrs',0,{}),t.Call(3,3,'get_mr',None,dict(project='a',mr_iid=1))]
        self.m = call(1,'list_mrs',{},[self.x])+call(2,'get_mr',self.e[-1].args,None)

    def test_future(self):
        self.m.pop()
        expected = b.extract(self.m,self.e,1)
        self.assertEqual(expected[:2],('unique',('a','1','a'*40)))
        self.m += call(3,'list_mrs',{},[dict(self.x,sha='b'*40)])
        self.assertEqual(b.extract(self.m,self.e,1),expected)

    def test_missing(self):
        self.m[1]['token'] = 'another'
        self.assertEqual(b.extract(self.m,self.e,1)[0],'unlinked')

    def test_truncated(self):
        self.m[1]['output'] = self.m[1]['output'][:-1]
        self.assertEqual(b.extract(self.m,self.e,1)[0],'cut')

    def test_simultaneous(self):
        for changes in (dict(ts=3),dict(at=3),dict(ts=4)):
            e = [self.e[0]._replace(**changes),self.e[1]]
            self.assertIsNone(b.extract(self.m,e,1)[1])

    def test_conflict(self):
        arg = dict(project='a')
        m = self.m[:2]+call(3,'list_mrs',arg,[dict(self.x,sha='b'*40)])+self.m[2:]
        e = [self.e[0],t.Call(2,2,'list_mrs',0,arg),self.e[1]]
        self.assertEqual(b.extract(m,e,2)[0],'conflict')

    def test_project(self):
        arg = dict(project='b',mr_iid=1)
        m = self.m[:2]+call(3,'get_mr',arg,None)
        self.assertEqual(b.extract(m,[self.e[0],self.e[1]._replace(args=arg)],1)[0],'no_match')

    def test_earlier_list_only(self):
        m = self.m[2:]+self.m[:2]
        self.assertEqual(b.extract(m,self.e[1:],0)[0],'absent')

    def test_no_service_success(self):
        self.e[0] = self.e[0]._replace(code=1)
        self.assertEqual(b.extract(self.m,self.e,1)[0],'failed')


if __name__=='__main__':
    unittest.main()
