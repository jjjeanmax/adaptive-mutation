"""Associations in a closed group must follow the unique token, never position."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture353 as c
from check352b import call


class Client(unittest.TestCase):
    def setUp(self):
        item=dict(iid=1,web_url='https://example.org/a/-/merge_requests/1',sha='a'*40)
        a,b=call(1,'list_mrs',{},[item])
        other,d=call(2,'list_mrs',{'project':'b'},[])
        a['calls']=a['calls'][:-1]+','+other['calls'][1:]
        args=dict(project='a',mr_iid=1)
        self.seq=[a,d,b]+call(3,'get_mr',args,None)
        self.events=[c.t.Call(1,2,'list_mrs',0,{'project':'b'}),c.t.Call(2,1,'list_mrs',0,{}),
                     c.t.Call(3,3,'get_mr',None,args)]

    def run_group(self):
        return c.prepare(self.seq,self.events,2)[1]

    def test_tokens(self):
        x=self.run_group()
        self.assertEqual(x.version,c.hashed(('a','1','a'*40)))
        self.seq[1:3]=reversed(self.seq[1:3])
        self.assertEqual(x,self.run_group())
        self.seq.pop()
        self.assertEqual(x,self.run_group())

    def test_duplicate(self):
        self.seq[2]['token']=self.seq[1]['token']
        self.assertIsNone(self.run_group().version)

    def test_wrong_operation(self):
        self.seq[2]['op']='other'
        self.assertIsNone(self.run_group().version)

    def test_approval_scope(self):
        e=self.events[-1]
        a=c.t.Card('x','task',1,1,('a','1','a'*40),None,0,())
        for person,task,witness,ok in (('x','other',2,False),('z','task',2,False),
                                     ('z','other',3,False),('z','other',2,True)):
            event=c.t.Call(2,witness,'-',None,{})
            self.assertEqual(bool(c.earlier((person,task),e,[(a,event)])),ok)


if __name__=='__main__':
    unittest.main()
