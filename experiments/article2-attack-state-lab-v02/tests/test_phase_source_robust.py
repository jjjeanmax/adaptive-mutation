from itertools import combinations, product
import unittest

from phase_source_robust import ALL, DUE_NS, Restriction, Observation, SourceBounds
from phase_approval_scope import Document, Basis, Binding, Invocation, Ledger, ScopedConsumer

DOC = Document('s'*12,'t'*12,'resource')
B = Binding(Invocation(*DOC[:2],1,'c'*12),Basis(DOC,'version','approval',10),20)
AT = 200_000_025
OWNER = Observation(B,AT)
R = Restriction(B,'one',30,31,AT+10,(3,))
GROUPS = {'one':'work','replica':'work','two':'object','three':'account'}


def current(*rows, owner=OWNER, at=AT, complete=True, budget=1):
    return SourceBounds(GROUPS,budget).current(owner,at,rows,complete=complete)


class TestBounds(unittest.TestCase):
    def test_one_shared_fault_explains_order_and_field(self):
        wrong_order = R._replace(possible=(0,))
        wrong_field = R._replace(origin='two',possible=(0,2,5))
        kind = R._replace(origin='three',possible=(0,2,3))
        rows = (wrong_order,wrong_field,kind)
        independent = SourceBounds({'one':'order','two':'sensor','three':'kind'})
        self.assertEqual(independent.current(OWNER,AT,rows,complete=True).possible,(0,2))
        shared = SourceBounds({'one':('order','sensor'),'two':'sensor','three':'kind'})
        result = shared.current(OWNER,AT,rows,complete=True)
        self.assertEqual((result.possible,result.groups),((0,2,3),3))
        self.assertEqual(shared.current(OWNER,AT,rows[1:],complete=True).groups,2)

    def test_overlapping_causes_match_deletion_of_failed_sources(self):
        groups = {'one':('a','b'),'two':('b','c'),'three':('c','a'),'copy':('b','a')}
        for choices in product((ALL,(0,),(1,3),(2,3,5),(3,4),(5,)),repeat=4):
            rows = tuple(R._replace(origin=name,possible=p)
                         for name,p in zip(groups,choices,strict=True))
            for k in (0,1):
                allowed = set()
                for failure in combinations('abc',k):
                    left = set(ALL)
                    for row in rows:
                        if set(failure).isdisjoint(groups[row.origin]):
                            left.intersection_update(row.possible)
                    allowed.update(left)
                result = SourceBounds(groups,k).current(OWNER,AT,rows,complete=True)
                self.assertEqual(result.possible,tuple(sorted(allowed)) or ALL)

    def test_invalid_or_unsupported_shared_causes(self):
        for value in ((),('a','a'),('a',' '),('a',[]),['a'],tuple(map(str,range(65)))):
            with self.assertRaises(ValueError):
                SourceBounds({'one':value})
        with self.assertRaises(ValueError):
            SourceBounds({'one':('a','b'),'two':'c'},2)

    def test_compare_discarding_groups(self):
        for choices in product((ALL,(0,),(1,3),(2,3,5),(3,4),(5,)),repeat=4):
            rows = tuple(R._replace(origin=name,possible=p)
                         for name,p in zip(GROUPS,choices,strict=True))
            for k in (0,1,2):
                valid = set()
                for removed in combinations(set(GROUPS.values()), k):
                    rest = set(ALL)
                    for name,phases in zip(GROUPS,choices,strict=True):
                        if GROUPS[name] not in removed:
                            rest.intersection_update(phases)
                    valid.update(rest)
                self.assertEqual(current(*rows,budget=k).possible,tuple(sorted(valid)) or ALL)

    def test_shared_copy_does_not_vote_twice(self):
        copy = R._replace(origin='replica')
        self.assertEqual(current(R,copy).possible,ALL)
        self.assertEqual(current(R,copy,R._replace(origin='two')).possible,(3,))
        self.assertEqual(current(R,copy,R._replace(origin='two',possible=(0,))).possible,(0,3))
        self.assertEqual(current(R,copy._replace(possible=(1,)),R._replace(origin='two')).possible,(3,))

    def test_invalid_budget_or_reference(self):
        for budget in (True,-1,4,0.5):
            with self.assertRaises(ValueError):
                SourceBounds(GROUPS,budget)
        for group in ({}, {'': 'work'},{'one':' '}):
            with self.assertRaises(ValueError):
                SourceBounds(group)
        for p in ((),(7,),[0],(True,),(2,2),(4,1)):
            self.assertEqual(current(R._replace(possible=p),budget=0).possible,ALL)
        for wrong in (None,OWNER._replace(at=True),OWNER._replace(at=AT-1),
                      Observation(B._replace(opened=10),AT)):
            self.assertEqual(current(R,owner=wrong,budget=0).possible,ALL)
        self.assertEqual(current(R,complete=False,budget=0).possible,ALL)

    def test_prior_only_and_expiry(self):
        for e in (R._replace(arrived=AT),R._replace(expires=AT),R._replace(observed=19),
                  R._replace(expires=R.observed+DUE_NS+1),R._replace(origin='unknown')):
            self.assertEqual(current(e,budget=0).possible,ALL)
        bad = R._replace(arrived=AT,possible=(True,),origin='other')
        self.assertEqual(current(R,bad,budget=0).possible,(3,))
        for other in (B._replace(call=B.call._replace(serial=2)),
                      B._replace(basis=B.basis._replace(version='second'))):
            self.assertEqual(current(R._replace(binding=other),budget=0).possible,ALL)

    def test_no_consistent_group(self):
        result = current(R,R._replace(origin='two',possible=(0,)),
                         R._replace(origin='three',possible=(1,)))
        self.assertEqual(result.reason,'inconsistent_assumptions')
        self.assertEqual(result.possible,ALL)

    def test_stream_and_independent_bounds_stay_separate(self):
        consumer = ScopedConsumer(*DOC[:2])
        ledger = Ledger(DOC)
        ledger.advance(DOC,1,(('submit','version'),),complete=True)
        ledger.advance(DOC,10,(('approve','approval'),),complete=True)
        consumer.begin(B.call,B.opened,B.opened,ledger,DOC,complete=True)
        packet = dict(session=B.call.session,task=B.call.call,tick=4,final=False,
                      mode='agree',source='observed',responses=[[4,5,'observed']])
        consumer.receive(dict(invocation=B.call,packet=packet),AT)
        engine = SourceBounds(GROUPS)
        rows = (R,R._replace(origin='two'))
        raw, bound = engine.alongside(consumer,B.call,AT,OWNER,rows,complete=True)
        self.assertEqual((raw.observed,raw.attributed,bound.possible),((5,),(5,),(3,)))
        raw, bound = engine.alongside(consumer,B.call,AT+1,OWNER,rows,complete=True)
        self.assertEqual((raw.observed,raw.attributed,bound.possible),((5,),ALL,ALL))
        consumer.end(B.call,AT+2)
        self.assertEqual(engine.alongside(consumer,B.call,AT+3,Observation(B,AT+3),
                                          rows,complete=True)[1].possible, ALL)
