import unittest

from phase_request_history import Query, LIMIT
from phase_request_series import Intake, Link
from phase_request_read_start import Signature, Start, features, Evidence, agreement
from phase_request_status_pair import Completed, status


def field(j,service=1,before='a',method='GET'):
    return Intake(Query(str(j),before,j,method),service)


class Onset(unittest.TestCase):
    def one(self,t,s,k,*,code=200,who='a',new=None,method='GET'):
        item = field(t,s,who,method)
        v, = k.begin(t,(item,),complete=True)
        self.assertTrue(k.close((Link(str(t),new or who),),
                                {} if code is None else {str(t):code},verified=True))
        return v

    def test_exact_age_and_no_suffix(self):
        k = Signature()
        self.assertIsNone(self.one(1,1,k))
        self.assertEqual(self.one(1+LIMIT,2,k),Start((0,1),(200,)))
        for j in range(3,8):
            self.assertEqual(len(self.one(j+LIMIT,2,k).codes),j-1)
        self.assertIsNone(self.one(8+LIMIT,2,k))
        self.assertIsNone(self.one(9+2*LIMIT,2,k))
        self.assertEqual(self.one(10+2*LIMIT,2,k),Start((0,0),(200,)))

    def test_renaming_and_closure(self):
        for a,b in ((1,2),(99,41)):
            k = Signature()
            self.one(2,a,k,code=401,new='b')
            self.one(3,b,k,who='b')
            self.assertEqual(self.one(4,b,k,who='b'),Start((0,1,1),(401,200)))
        for change in (dict(method='POST'),dict(code=None),dict(code=True)):
            k = Signature()
            self.one(1,0,k,**change)
            self.assertIsNone(self.one(2,1,k))

    def test_group_and_rotations(self):
        k = Signature()
        self.one(1,0,k)
        self.assertEqual(k.begin(3,(field(2),field(3)),complete=True),(None,None))
        self.assertTrue(k.close((Link('2','a'),Link('3','b')),{'2':200,'3':200},verified=True))
        self.assertIsNone(self.one(5,1,k,who='b'))
        self.assertEqual(k.begin(6,(field(2),),complete=True),(None,))
        self.assertFalse(k.valid)

    def test_no_invented_singleton(self):
        ctx = Start((0,1),(401,))
        pair = tuple({k:((0,11,0,0,0,0),(0,1,0,0,0,0),3)} for k in features(ctx))
        self.assertTrue(agreement(pair,ctx))
        self.assertFalse(agreement((pair[0],{}),ctx))
        self.assertEqual(Evidence(True,True,False).variants(2),(3,2,3))
        self.assertEqual(Evidence(True,True,True).variants(2),(3,2,2))
        for mask in range(1,64):
            if mask!=2:
                self.assertEqual(Evidence(True,True,True).variants(mask),(mask,)*3)

    def test_completed_code(self):
        v = Completed(('s','t',1),'r','a','b',200,3)
        w = v._replace(arrived=5)
        self.assertEqual(status(v,w,6,verified=True),200)
        self.assertIsNone(status(v,w,6))
        self.assertIsNone(status(v,w,5,verified=True))
        self.assertIsNone(status(v,None,7,verified=True))
        for k,val in zip(w._fields,(('s','t',2),'o','b','a',401,-1)):
            self.assertIsNone(status(v,w._replace(**{k:val}),6,verified=True))
