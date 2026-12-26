import unittest

from phase_request_history import Query, LIMIT
from phase_request_series import Intake, Link
from phase_request_restored import Hint
from phase_request_prefix import PrefixHistory, Prefix, fit, refine, support, ALL


def get(rid,owner='a',service=0):
    return Intake(Query(str(rid),owner,0,'GET'),service)


def call(h,at,rid,owner='a',service=0,target=None,code=200):
    value, = h.begin(at,(get(rid,owner,service),),complete=True)
    links = (Link(str(rid),target or owner),)
    if not h.close(links,{} if code is None else {str(rid):code},verified=True):
        raise AssertionError('bad closure')
    return value


FIRST = Prefix('GET',(('GET',200,False),))


class PrefixTest(unittest.TestCase):
    def test_strict_limit(self):
        for reset in (True,False):
            h = PrefixHistory(reset=reset)
            self.assertIsNone(call(h,0,1))
            self.assertEqual(call(h,LIMIT,2,service=1),FIRST)
            self.assertEqual(call(h,2*LIMIT+1,3) is None,reset)

    def test_long_history_is_not_a_new_start(self):
        h = PrefixHistory()
        rows = [call(h,n,n) for n in range(6)]
        self.assertEqual([bool(x) for x in rows],[False,True,True,False,False,False])
        self.assertIsNone(call(h,LIMIT+6,10))
        self.assertEqual(call(h,LIMIT+7,11,service=8),FIRST)

    def test_rotation_and_hint(self):
        h = PrefixHistory()
        call(h,0,'one',target='b')
        self.assertEqual(h.begin(1,(Hint('two','b','GET',1),),complete=True),(FIRST,))
        self.assertTrue(h.close((Link('two','b'),),{'two':403},verified=True))
        self.assertEqual(call(h,2,'three','b',1).tail[-1],('GET',403,True))

    def test_relabel_time_and_keys(self):
        for base,name,svc in ((0,'a',1),(12_000_000,'b',17)):
            h = PrefixHistory()
            call(h,base,'x',name,svc)
            self.assertEqual(call(h,base+2,'y',name,svc+1),FIRST)

    def test_coincident_calls_poison_the_prefix_only_for_their_line(self):
        for order in ((0,1,2),(2,1,0)):
            h = PrefixHistory()
            fields = (get(1),get(2),get(3,'z'))
            links = (Link('1','b'),Link('2','a'),Link('3','z'))
            h.begin(0,tuple(fields[i] for i in order),complete=True)
            self.assertTrue(h.close(tuple(links[i] for i in order),
                                     dict.fromkeys(('1','2','3'),200),verified=True))
            self.assertIsNone(call(h,1,4,'b',1))
            self.assertEqual(call(h,2,5,'z',1),FIRST)
            self.assertIsNone(call(h,3,6,'b',2))

    def test_multi_rotation_poison(self):
        h = PrefixHistory()
        h.begin(0,(get(1),get(2,'b')),complete=True)
        self.assertTrue(h.close((Link('2','c'),Link('1','b')),
                                {'1':200,'2':200},verified=True))
        self.assertIsNone(call(h,1,3,'c'))
        self.assertIsNone(call(h,2,4,'c'))

    def test_missing_code_is_not_a_reset(self):
        h = PrefixHistory()
        call(h,0,1,code=None)
        self.assertIsNone(call(h,1,2))
        self.assertIsNone(call(h,2,3))
        self.assertIsNone(call(h,LIMIT+3,4))
        self.assertIsNotNone(call(h,LIMIT+4,5))

    def test_incomplete_or_unverified_disables_refinement(self):
        for flag in (False,True):
            h = PrefixHistory()
            h.begin(0,(get(1),),complete=flag)
            self.assertFalse(h.close((Link('1','a'),),{},verified=not flag))
            self.assertFalse(h.valid)
            self.assertEqual(h.begin(1,(get(2),),complete=True),(None,))

    def test_support_protects_validation_minority(self):
        train = [(FIRST,1,k%3) for k in range(10)]
        table = fit(train,[(FIRST,0,1)])
        self.assertEqual(refine(table,FIRST,ALL,unresolved=True),3)
        self.assertEqual(refine(table,FIRST,ALL,unresolved=False),ALL)
        self.assertEqual(refine(table,FIRST,8,unresolved=True),8)
        self.assertEqual(refine(table,None,ALL,unresolved=True),ALL)
        self.assertEqual(fit(train[:-1],[(FIRST,1,1)]),{})
        self.assertEqual(fit(train,[]),{})
        self.assertEqual(fit([(FIRST,1,2)]*10,train),{})
        self.assertEqual(support(((0,)*6,(1,)*6,3)),ALL)
