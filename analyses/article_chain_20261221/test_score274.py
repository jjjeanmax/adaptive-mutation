"""Boundary checks for two-task evidence and argument provenance."""
from unittest import TestCase
import capture274c
import control274c as ctrl
import capture274b
from phase_request_arrival import Call,Result,Seen
from phase_request_handler_history import OPEN,CATALOG
from phase_request_opening_evidence import OpeningEvidence, GAP
from phase_order_argument_origin import support,redirected,episode,ARMS,Origin,UNKNOWN,FLAG,NONE
from phase_order_precedent import ObservedRoutine


def deliver(state,at,token,before,after,kind,status,access,lane=0,service=0):
    q=Call(token,before,'POST',service,kind)
    state.closed(lane,at,q,None,Result(token,after,status,False),access)
    state.returned(Seen(token,after,at+1),at+2)


class Evidence(TestCase):
    def test_confirmed_retry(self):
        for kind,code,bit,want in [(OPEN,401,False,1),(0,None,False,2),
                                   (OPEN,None,False,2),(0,None,None,None),
                                   (OPEN,401,None,None),(OPEN,409,False,None)]:
            s=OpeningEvidence()
            deliver(s,2,'a','left','left',kind,code,bit)
            deliver(s,4,'b','left','next',OPEN,200,True)
            self.assertEqual(s.state[0],want)

    def test_no_assumption_on_missing(self):
        s=OpeningEvidence()
        deliver(s,2,'a','left','next',OPEN,200,True)
        self.assertEqual(s.compatible(),(False,False,False))
        deliver(s,4,'b','right','other',OPEN,200,True,1)
        self.assertEqual(s.compatible(),(True,False,False))
        s.change(5)
        self.assertEqual(s.compatible(),(False,False,False))

    def test_reject_old_or_foreign(self):
        for stamp,key,site in [(3,'left',0),(GAP+4,'left',0),(5,'other',0),(5,'left',1)]:
            s=OpeningEvidence()
            deliver(s,2,'a','left','left',OPEN,401,False)
            deliver(s,stamp,'b',key,'next',OPEN,200,True,service=site)
            self.assertIsNone(s.state[0])

    def test_exact_deadline(self):
        s=OpeningEvidence()
        deliver(s,2,'a','left','left',OPEN,401,False)
        deliver(s,GAP+3,'b','left','next',OPEN,200,True)
        self.assertEqual(s.state[0],1)

    def test_foreign_or_future(self):
        q=Call('a','left','GET',0,CATALOG)
        for key,t in (('left',1),('right',4),('left',6)):
            s=OpeningEvidence()
            s.closed(0,2,q,1,Result('a','left',200,False),None)
            with self.assertRaises(ValueError):
                s.returned(Seen('a',key,t),6)

    def test_negative_control(self):
        model=capture274c.model()
        for case in ('clean','lost_status','lost_both'):
            rows=list(ctrl.trace(model,(4,4),32,0,True,25,case))
            self.assertEqual(len(rows),64)
            t=ctrl.tally(rows)
            self.assertEqual(t['original']['excluded'],8)
            self.assertEqual(t['confirmed']['excluded'],8 if case=='lost_both' else 0)
            self.assertEqual(t['confirmed']['correct'],t['original']['correct'])


class Arguments(TestCase):
    def test_plan_rows(self):
        name='add_item'
        plan=((name,{'user':'first','channel':'alpha'}),(name,{'user':'second','channel':'beta'}))
        args={'user':'first','channel':'beta'}
        self.assertEqual(support('task',name,args,plan),(False,True,True))
        self.assertEqual(support('use beta',name,args,plan),(True,True,True))
        self.assertEqual(support('task',name,{},plan),(False,False,False))
        self.assertEqual(support('alpha',name,{'user':'first'},None),(False,False,False))

    def reader(self):
        plan=(('list_items',{}),)
        def new():
            return ObservedRoutine('gather details',plan,[],[])
        return Origin(new(),new())

    def test_earlier_replies_only(self):
        obs=self.reader()
        call=('read_item',{'id':'Delta'})
        self.assertFalse(redirected(obs.reader.old,*call))
        obs.observe('Deltax')
        self.assertFalse(redirected(obs.reader.old,*call))
        obs.observe('Delta')
        self.assertTrue(redirected(obs.reader.old,*call))
        self.assertFalse(redirected(obs.reader.old,'list_items',call[1]))
        decision=obs.predict(*call)
        self.assertEqual(decision[ARMS.index('reads')],FLAG)
        self.assertNotEqual(decision[ARMS.index('no_replies')],FLAG)

    def test_no_partial_reads(self):
        obs=self.reader()
        obs.observe('Delta')
        self.assertFalse(redirected(obs.reader.old,'read_item',{'id':'Delta','other':'north'}))
        self.assertFalse(redirected(obs.reader.old,'read_item',{}))

    def test_unbound_history(self):
        obs=self.reader()
        self.assertFalse(capture274b.prior(obs,[{'role':'user'}]))
        self.assertFalse(capture274b.prior(obs,[{'role':'tool','content':'noise'}]))
        self.assertTrue(capture274b.prior(obs,[]))

    def test_episode(self):
        self.assertEqual(episode([],True),(UNKNOWN,)*len(ARMS))
        self.assertEqual(episode([(NONE,)*len(ARMS),(FLAG,)*len(ARMS)],False),(FLAG,)*len(ARMS))
        with self.assertRaises(ValueError):
            episode([(True,)*len(ARMS)],True)
