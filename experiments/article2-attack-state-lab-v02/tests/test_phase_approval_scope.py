from itertools import product
import unittest

from phase_approval_scope import ALL, Basis, Binding, Document, Invocation, Ledger, Observation, ScopedConsumer

DOC=Document('s'*12,'t'*12,'resource')
CALL=Invocation(*DOC[:2],1,'c'*12)
BASIS=Basis(DOC,'version','approval',10)
START=20
CUT=START+200_000_000
EXPIRY=CUT+250_000_000
OWNER=Binding(CALL,BASIS,START)


def ledger():
    l=Ledger(DOC)
    l.advance(DOC,1,(('submit',BASIS.version),),complete=True)
    l.advance(DOC,10,(('approve',BASIS.approval),),complete=True)
    return l


def packet(q,call=CALL):
    return dict(invocation=call,packet=dict(session=call.session,task=call.call,tick=4,
                final=False,mode='agree',source='observed',responses=[[4,q,'observed']]))


def setup(q,complete=True):
    l=ledger()
    c=ScopedConsumer(*DOC[:2])
    c.begin(CALL,START,START,l,DOC,complete=complete)
    c.receive(packet(q),CUT)
    return c,l


class ApprovalTest(unittest.TestCase):
    def test_strict(self):
        l=ledger()
        for bad in [DOC._replace(resource='other'),tuple(DOC),DOC._replace(task='x')]:
            self.assertIsNone(l.query(bad,11))
        for t in (True,10,9):
            self.assertIsNone(l.query(DOC,t))
        self.assertEqual(l.query(DOC,11),BASIS)

    def test_revocation_resubmission_duplicate_and_loss(self):
        for kind in ('submit','reject','use','approve'):
            l=ledger()
            l.advance(DOC,11,((kind,'new'),),complete=True)
            self.assertIsNone(l.query(DOC,12))
            l.advance(DOC,12,(('approve','new2'),),complete=True)
            self.assertEqual(l.query(DOC,13) is not None,kind=='submit')
        for change,flag in [((('reject','approval'),),True),((),False),((),1)]:
            l=ledger()
            l.advance(DOC,13,change,complete=flag)
            self.assertFalse(l.valid)

    def test_all_phases_expire_on_the_original_clock(self):
        for q in range(6):
            c,l=setup(q)
            self.assertIsNone(l.query(DOC,CUT))
            for t in (CUT,EXPIRY-1,EXPIRY):
                s=c.current(CALL,t,Observation(OWNER,t),complete=True)
                self.assertEqual(s.attributed,(q,) if t<EXPIRY else ALL)
                self.assertEqual(s.observed,s.attributed)

    def test_contradiction_never_backfilled(self):
        for q,b in product(range(6),[
            OWNER._replace(call=CALL._replace(serial=2)),
            OWNER._replace(basis=BASIS._replace(version='older')),
            OWNER._replace(basis=BASIS._replace(document=DOC._replace(resource='other'))),
            OWNER._replace(basis=BASIS._replace(at=True)),
            OWNER._replace(opened=START-1),None]):
            c,_=setup(q)
            x=c.current(CALL,CUT,Observation(b,CUT),complete=True)
            self.assertEqual(x.observed,(q,))
            self.assertEqual(x.attributed,ALL)
            self.assertEqual(c.current(CALL,CUT+1,Observation(OWNER,CUT+1),complete=True).attributed,ALL)

    def test_lost_approval_stale_snapshot_and_change(self):
        for case in range(5):
            c,l=setup(5,case!=0)
            if case==1:
                l.advance(DOC,CUT-1,(('reject','x'),),complete=True)
            if case==2:
                c.end(CALL,CUT)
            snap=Observation(OWNER,CUT-1 if case==3 else CUT)
            self.assertEqual(c.current(CALL,CUT,snap,complete=case!=4).attributed,ALL)

    def test_repeated_basis_is_not_reusable(self):
        c,l=setup(3)
        newcall=CALL._replace(serial=2,call='y'*12)
        c.begin(newcall,CUT+1,CUT+2,ledger(),DOC,complete=True)
        self.assertIsNone(c.binding)
        self.assertFalse(c.receive(packet(3),CUT+3))

    def test_other_call_preserves_independent_active_call(self):
        c,l=setup(5)
        foreign=CALL._replace(task='x'*12)
        self.assertEqual(c.current(foreign,CUT,None,complete=True).attributed,ALL)
        self.assertEqual(c.current(CALL,CUT,Observation(OWNER,CUT),complete=True).attributed,(5,))
