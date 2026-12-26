"""Streaming constraints and conservative handling of missing observations."""
import unittest
from phase_request_service_history import History, Context, descriptions, fit, refine, select
from phase_request_restored import Hint
from phase_request_series import Link
from test_phase_request_recurrence import item


def batch(h,i,f,after='a',status=200):
    ctx, = h.begin(i,(f,),complete=True)
    name = str(i)
    assert h.close((Link(name,after),),{name:status},verified=True)
    return ctx


class TaskServiceTest(unittest.TestCase):
    def test_invariant_and_no_current_status(self):
        def replay(a,b,last):
            h = History()
            batch(h,0,item(0,a,5,'GET'))
            batch(h,1,item(1,b,8,'POST'),status=201)
            return batch(h,2,item(2,a,5,'POST'),status=last)
        ctx = replay(1,2,404)
        self.assertEqual(ctx,replay(7,8,200))
        self.assertEqual(ctx.previous,('GET',200))
        self.assertEqual(ctx.tail,(('GET',200,True),('POST',201,False)))

    def test_rotation_and_old_object(self):
        h = History()
        batch(h,0,item(0),after='b')
        for i in range(1,18):
            batch(h,i,item(i,1,1,'POST','b'),after='b')
        ctx = batch(h,18,item(18,1,0,'GET','b'),after='b')
        self.assertEqual(len(ctx.tail),6)
        self.assertEqual(ctx.distance,18)
        self.assertEqual(ctx.previous,('GET',200))
        h.begin(19,(item(19),),complete=True)
        self.assertFalse(h.valid)

    def test_partial_loss_clears_one_service_only(self):
        h = History()
        batch(h,0,item(0,1))
        batch(h,1,item(1,2))
        ctx = batch(h,2,Hint('2','a','POST',1))
        self.assertEqual(ctx.previous,())
        self.assertEqual(batch(h,3,item(3,1)).previous,())
        self.assertEqual(batch(h,4,item(4,2)).previous,('GET',200))

    def test_concurrent_and_missing_status_reset(self):
        h = History()
        batch(h,0,item(0))
        c = h.begin(1,(item(1),item(2)),complete=True)
        self.assertEqual(c,(Context('GET'),)*2)
        self.assertTrue(h.close((Link('2','a'),Link('1','a')),
                                {'1':200,'2':200},verified=True))
        self.assertEqual(batch(h,3,item(3)),Context('GET'))
        batch(h,4,item(4),status=None)
        self.assertEqual(batch(h,5,item(5)),Context('GET'))

    def test_case_support_and_conflicts(self):
        c = Context('POST',(('GET',200,True),))
        train = [(c,4,i%3) for i in range(10)]
        val = [(c,4,'a')]
        for x,y in ((train[:-1],val),(train,[]),(train,[(c,3,'b')]),
                    (train+[(c,0,'f')],val),([(c,4,0)]*12,val)):
            self.assertEqual(fit(x,y),{})
        table = fit(train,val)
        self.assertEqual(select(table,c),(16,16,16,63))
        for proposed in (1,16,17):
            self.assertEqual(refine(table,c,proposed,unresolved=True),proposed)
        self.assertEqual(refine(table,c,63,unresolved=False),63)
        self.assertEqual(refine(table,c,63,unresolved=True),16)

    def test_broken_lineage_retires(self):
        for links in ((Link('0','b'),Link('1','a')),(Link('0','c'),Link('1','c'))):
            h = History()
            h.begin(1,(item(0),item(1,key='b')),complete=True)
            self.assertFalse(h.close(links,{},verified=True))
            self.assertFalse(h.valid)
            self.assertEqual(h.begin(2,(item(3),),complete=True),(Context(''),))
