import unittest

from phase_request_ingress import Ingress, Grant, Call, Result, reconcile
from phase_request_continuation import Continuation

OPEN = Call('request','old','POST',0,3)
OK = Grant('request','old',0,'new',True)
DENY = Grant('request','old',0,'old',False)
OTHER = Call('read','other','GET',1,1)


def event(q=OPEN):
    return 100,q,(),None,None,()


class Model:
    broken = False
    def __init__(self):
        self.items = []

    def continuation(self,at,q,receipts,**kwargs):
        self.items.append((q,kwargs.get('proof')))
        return Continuation(4,4,4,4,4)

    def close(self,r,witness=None,**kwargs):
        self.items.append((r,witness))
        return object() if witness else None


class IngressTests(unittest.TestCase):
    def test_auth_is_not_an_http_code(self):
        for kind in (0,3):
            for g in (OK,DENY):
                r,bit,size = reconcile(OPEN._replace(kind=kind),(g,))
                self.assertEqual((r.after,bit),(g.after,g.granted))
                self.assertIsNone(r.status)
                self.assertIsNone(size)

    def test_conflicts(self):
        for grants in [(),(OK,OK),(OK,DENY),[OK],(tuple(OK),)]:
            self.assertIsNone(reconcile(OPEN,grants))
        for g in [OK._replace(token='other'),OK._replace(before='other'),OK._replace(after=''),
                  OK._replace(after='old'),OK._replace(granted=1),DENY._replace(after='new'),
                  OK._replace(service=1),OK._replace(service=False)]:
            self.assertIsNone(reconcile(OPEN,(g,)))

    def test_bad_route(self):
        for q in (OPEN._replace(kind=4),OPEN._replace(method='GET'),OPEN._replace(service=False)):
            self.assertIsNone(reconcile(q,(OK,)))

    def test_decision_is_prior(self):
        for grants in [(OK,), (DENY,), ()]:
            observer = Ingress(Model())
            self.assertEqual(observer.issue(event()),4)
            self.assertEqual(observer.model.items,[(OPEN,None)])
            observer.finish('request',authorizations=grants)
            self.assertEqual(bool(observer.tickets),grants==(OK,))

    def test_block_only_unbound_lines(self):
        observer = Ingress(Model())
        self.assertEqual(observer.issue(event(OTHER)),4)
        observer.finish('read',ordinary=(Result('read','other',200,False),None,5))
        observer.issue(event())
        self.assertFalse(observer.finish('request',authorizations=(OK,OK)))
        for key in ('new','old'):
            self.assertEqual(observer.issue(event(OTHER._replace(token=key,before=key))),63)
            self.assertFalse(observer.finish(key,authorizations=()))
        self.assertEqual(observer.issue(event(OTHER._replace(token='again'))),4)
        self.assertIsNone(observer.model.items[-1][1])

    def test_reuse(self):
        observer = Ingress(Model())
        observer.issue(event())
        observer.finish('request',authorizations=(DENY,))
        with self.assertRaises(ValueError):
            observer.issue(event())

    def test_missing_and_foreign(self):
        for token,kw in [('other',dict(authorizations=(OK,))),('request',{}),
                         ('request',dict(ordinary=(Result('request','new',200,False),True,5))),
                         ('request',dict(ordinary=(),authorizations=(OK,)))]:
            observer = Ingress(Model())
            observer.issue(event())
            with self.assertRaises(ValueError):
                observer.finish(token,**kw)
            self.assertTrue(observer.broken)

    def test_ticket_bound(self):
        observer = Ingress(Model())
        observer.issue(event())
        observer.finish('request',authorizations=(OK,))
        observer.issue(event(OTHER._replace(before='new')))
        self.assertIs(observer.tickets['new'],observer.model.items[-1][1])
        with self.assertRaises(ValueError):
            observer.issue(event())
