import unittest
from types import SimpleNamespace
from phase_response_witness import Completion, Binding
from phase_request_channel import m
from phase_request_exclusions import Context


def fixture():
    n=len(m.OPS)
    tree=SimpleNamespace(fast=((0,0)+(0,1)*n,(0,0)+(0,1)*n),slow=((0,0,0),))
    rows=SimpleNamespace(exact=tuple(((b,0,(b,)*6),)*n for b in (1,2)),
                         methods=(((0,-1),)*n,),additions={(1,'G','G',401,1):4})
    table=SimpleNamespace(replicated={Context('G',1,('G',404,1),('start',)):8,
                  Context('G',5,('G',401,1),('G',409,1)):16})
    return Completion(SimpleNamespace(source=tree,rows=rows),table)


class TestCompletion(unittest.TestCase):
    def setUp(self):
        self.k=Binding(1,2,3)
        self.model=fixture()

    def packed(self,code,**kw):
        return self.model.pack(self.k,0,'GET','G',code,**kw)

    def test_partition(self):
        for op in m.OPS:
            method='GET' if op in 'GDCRX' else 'POST'
            for code in range(100,600):
                line=self.model.stream(self.k)
                ref=self.model.model.stream()
                ev=self.model.pack(self.k,0,method,op,code)
                self.assertEqual(line.issue(0,method,op),ref.issue(0,method,op))
                line.finish(witness=ev)
                ref.finish(code)
                self.assertEqual(line.issue(1,'GET','G'),ref.issue(1,'GET','G'))

    def test_one_bit(self):
        for code,expected in [(401,13),(200,2),(404,13)]:
            s=self.model.stream(self.k)
            s.issue(0,'GET','G')
            s.finish(witness=self.packed(code,binary=True))
            self.assertEqual(s.issue(1,'GET','G'),expected)

    def test_older_correction(self):
        s=self.model.stream(self.k)
        for i,code in enumerate([409,401]):
            s.issue(i,'GET','G')
            s.finish(witness=self.model.pack(self.k,i,'GET','G',code))
        self.assertEqual(s.issue(2,'GET','G'),21)

    def test_reject_and_keep_union(self):
        ok=self.packed(401)
        for change in (dict(key=Binding(2,2,3)),dict(key=Binding(1,1,3)),
                       dict(key=Binding(1,2,4)),dict(key=(1,2,3)),dict(number=1),
                       dict(number=False),dict(op='D'),dict(symbol=1000),
                       dict(symbol=True),dict(binary=1),dict(binary=True,symbol=2)):
            s=self.model.stream(self.k)
            s.issue(0,'GET','G')
            self.assertRaises(ValueError,s.finish,None,ok._replace(**change))
            self.assertRaises(ValueError,s.finish,None,ok)
            self.assertEqual(s.issue(1,'GET','G'),15)

    def test_conflict(self):
        s=self.model.stream(self.k)
        s.issue(0,'GET','G')
        self.assertRaises(ValueError,s.finish,200,self.packed(401))
        self.assertEqual(s.issue(1,'GET','G'),15)

    def test_consistent(self):
        s=self.model.stream(self.k)
        s.issue(0,'GET','G')
        s.finish(401,self.packed(401,binary=True))
        self.assertEqual(s.issue(1,'GET','G'),5)

    def test_protocol(self):
        s=self.model.stream(self.k)
        self.assertRaises(ValueError,self.model.stream,Binding(1,0,1))
        self.assertRaises(ValueError,s.finish)
        self.assertRaises(ValueError,s.issue,1,'GET','G')
        self.assertRaises(ValueError,s.issue,0,'POST','G')
        for bad in (None,True,0,'404',600):
            self.assertRaises(ValueError,self.packed,bad)
        self.assertEqual(s.issue(0,'GET','G'),1)
        self.assertRaises(ValueError,s.issue,0,'GET','G')
        s.finish()
        self.assertEqual(s.issue(1,'GET','G'),15)
