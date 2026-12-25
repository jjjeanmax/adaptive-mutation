import unittest
from random import Random
from unittest.mock import patch
from phase_request_observer import Answer, Observer, Query, Completion, Witness
from phase_request_ready import PreparedObserver


def models():
    return ([{} for _ in range(6)],530000),{}


class PreparedTests(unittest.TestCase):
    def setUp(self):
        self.obs = PreparedObserver(*models())
        self.q = Query('0','s',0,'GET')

    def test_requires_matching_live_snapshot(self):
        o,q = self.obs,self.q
        self.assertEqual(o.decide(0,q,q,live=True),Answer())
        foreign = PreparedObserver(*models()).version
        self.assertEqual(o.decide(0,q,q,live=True,version=foreign),Answer())
        token = o.version
        self.assertEqual(o.decide(0,q,q,live=1,version=token),Answer())
        self.assertEqual(o.decide(0,q,q,live=True,version=token).reason,'first')
        self.assertEqual(o.decide(0,q,q,live=True,version=token),Answer())
        nxt = q._replace(request='1')
        self.assertEqual(o.decide(1,nxt,nxt,live=True,version=token),Answer())
        self.assertTrue(o.finish(0,((Completion(q,'s',200),None),),complete=True))
        self.assertEqual(o.decide(1,nxt,nxt,live=True,version=token),Answer())
        self.assertEqual(o.decide(0,nxt,nxt,live=True,version=o.version),Answer())
        self.assertEqual(o.decide(1,q,q,live=True,version=o.version),Answer())
        self.assertEqual(o.decide(1,nxt,nxt,live=True,version=o.version).reason,'observed')

    def test_typed_binding(self):
        o,q = self.obs,self.q
        class Spoof:
            def __eq__(self,obj):
                raise AssertionError('untrusted comparator')
        for field,value in (('request',' '),('request','x'*129),('before',''),
                            ('method','get'),('resource',False),('resource',-1),
                            ('before',Spoof()),('method',Spoof())):
            other = q._replace(**{field:value})
            for a,b in ((q,other),(other,q),(other,other)):
                self.assertEqual(o.decide(0,a,b,live=True,version=o.version),Answer())
        self.assertEqual(o.pending,{})

    def test_group_rotation_and_failure(self):
        o,q = self.obs,self.q
        other = Query('1','t',1,'GET')
        for x in (q,other):
            self.assertEqual(o.decide(1,x,x,live=True,version=o.version).reason,'first')
        group = ((Completion(q,'z',200),None),(Completion(other,'t',200,False),None))
        self.assertTrue(o.finish(1,group,complete=True))
        for sid,reason in (('s','invalid'),('z','observed'),('t','missing')):
            x = Query(sid,sid,0,'GET')
            self.assertEqual(o.decide(2,x,x,live=True,version=o.version).reason,reason)
        self.assertFalse(o.finish(2,group,complete=False))
        self.assertIsNone(o.version)
        self.assertEqual(o.decide(3,q,q,live=True,version=o.version),Answer())

    def test_no_read_on_failed_refresh(self):
        o,q = self.obs,self.q
        token = o.version
        o.decide(0,q,q,live=True,version=token)
        with patch('phase_request_ready.view',side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                o.finish(0,((Completion(q,'s',200),None),),complete=True)
        self.assertIsNone(o.version)
        x = Query('new','s',0,'GET')
        for v in (None,token):
            self.assertEqual(o.decide(1,x,x,live=True,version=v),Answer())

    def test_equivalent_on_bounded_histories(self):
        rng = Random(142)
        for limit in (2,12):
            a,b = Observer(*models(),limit=limit),PreparedObserver(*models(),limit=limit)
            for i in range(85):
                group = []
                for j in range(1+i%3):
                    q = Query(str((i,j)),'s',rng.randrange(6 if i%2 else 200),
                              rng.choice(('GET','POST')))
                    expected = a.decide(i,q,q,live=True)
                    self.assertEqual(b.decide(i,q,Query(*q),live=True,version=b.version),expected)
                    c = Completion(q,'s',rng.choice((200,401)),i%3!=0)
                    w = Witness(q,'s',i,'flow',bool(i%2)) if i%4==0 else None
                    group.append((c,w))
                for obs in (a,b):
                    self.assertTrue(obs.finish(i,tuple(group),complete=True))

    def test_diagnostic_never_removes_routine(self):
        o = self.obs
        for i in range(4):
            q = Query(str(i),'s',0,'POST')
            o.decide(i,q,q,live=True,version=o.version)
            w = Witness(q,'s',i,'auth',i==3)
            self.assertTrue(o.finish(i,((Completion(q,'s',200,False),w),),complete=True))
        q = Query('4','s',1,'GET')
        self.assertEqual(o.decide(4,q,q,live=True,version=o.version),
                         Answer(63,8,63,'purpose_unverified'))
