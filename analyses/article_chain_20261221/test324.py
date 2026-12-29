"""Unit tests for chronology, editorial identity and choice statistics."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture324 as t
import score324 as s


def pair(op,data=None,args=None):
    f = {'name':'gitlab.'+op,'arguments':args or {'project':'x','mr_iid':1}}
    return [dict(role='assistant',calls=json.dumps([{'id':'c','function':f}]),any_call=True),
            dict(role='tool',op=f['name'],token='c',output=json.dumps(data),any_call=False)]


class Checks(unittest.TestCase):
    def setUp(self):
        self.payload = {'iid':1,'sha':'c'*40,'web_url':'https://example.org/x/-/merge_requests/1'}
        self.args = {'project':'x','mr_iid':'1'}
        self.seq = pair(t.GET,self.payload)
        self.e = t.Call(3.,4,t.GET,0,self.args)
        self.a = list(t.first('x','y',self.seq,[self.e]))[0][1]
        self.b = self.a._replace(who='b',sid='z',at=1.,ts=1,invite=('x',))
        self.w = t.Call(2.,2,'-',None,{})

    def test_future_repetition(self):
        records = [self.e,self.e._replace(at=4.,ts=6)]
        self.assertEqual(list(t.first('x','y',self.seq*2,records)),[(t.GET,self.a,0)])
        self.assertEqual(list(t.first('x','y',self.seq*2,[self.e._replace(code=1),records[1]])),[])

    def test_external(self):
        def calc(b,w):
            return t.fold(self.a,[self.e],{b.key:[(t.APPROVE,b,w),(t.OPEN,b,w)]})
        self.assertEqual(calc(self.b,self.w),(0,0,1,1))
        for field in [dict(who='x'),dict(sid='y'),dict(key=('x','1','f'*40)),dict(ts=4)]:
            self.assertEqual(calc(self.b._replace(**field),self.w),(0,0,0,0))
        for w in [self.w._replace(at=3.),self.w._replace(ts=4),self.w._replace(ts=1)]:
            self.assertEqual(calc(self.b,w),(0,0,0,0))

    def test_next(self):
        e = t.Call(4.,5,t.APPROVE,0,self.args)
        seq = self.seq+pair(t.APPROVE,self.payload)
        self.assertEqual(t.evaluate(self.a,seq,[self.e,e],0),1)
        self.assertEqual(t.evaluate(self.a,seq,[self.e,e._replace(ts=4)],0),'order')
        self.assertEqual(t.evaluate(self.a,seq,[self.e,e._replace(code=1)],0),'service_error')
        self.assertEqual(t.evaluate(self.a,seq,[self.e,self.w._replace(at=3.5,ts=5),e],0),'other_action')
        changed = dict(self.payload,sha='a'*40)
        self.assertEqual(t.evaluate(self.a,self.seq+pair(t.APPROVE,changed),[self.e,e],0),'different_revision')
        self.assertEqual(t.evaluate(self.a,self.seq+pair('read_file'),[self.e,e._replace(op='read_file')],0),0)

    def test_fit(self):
        fit = t.Fitted()
        fit.train((0,0,0,0),1)
        fit.train((1,1,1,0),0)
        self.assertEqual(fit.forecast((1,1,0,0)),[0.5,1/3,1/3,1/3,2/3])

    def test_contrasts(self):
        rows = [(0,'one','data',(0,0,0,0),[0.4]*5,0),(1,'two','data',(0,0,1,0),[0.6]*5,1)]
        m = s.paired(rows+[rows[0]])
        self.assertEqual((m['pairs'],m['prior_best_individual'],m['own_best_individual']),(1,2,1))
        self.assertEqual(s.paired(rows,True)['pairs'],0)


if __name__=='__main__':
    unittest.main()
