import unittest

from phase_request_read_history import LIMIT, ReadHistory, Witness, widen
from phase_request_series import Intake, Query, Link
from phase_request_restored import Hint


def get(r, owner='t', method='GET'):
    return Intake(Query(r, owner, 1, method), 0)


def step(h, at, rid, method='GET', code=None, owner='t', after=None):
    v, = h.begin(at,(get(rid,owner,method),),complete=True)
    if not h.close((Link(rid,after or owner),), {} if code is None else {rid:code},
                   verified=True):
        raise AssertionError('close failed')
    return v


class TestReadHistory(unittest.TestCase):
    def test_only_ever_widens_single_q1(self):
        for m in range(1,64):
            self.assertEqual(widen(m,True),3 if m==2 else m)
            self.assertEqual(widen(m,False),m)
        for m in (False,0,64,-1,None):
            self.assertEqual(widen(m,True),63)
        self.assertEqual(widen(2,1),63)

    def test_unavailable_code_not_a_failure(self):
        for code in (None,False,200,204,299,'500',600,99):
            h = ReadHistory()
            step(h,1,'r',code=code)
            self.assertEqual(step(h,2,'s').alternatives(),(True,)*4)

    def test_no_current_reply_and_exact_boundary(self):
        for gap in (LIMIT,LIMIT+1):
            h = ReadHistory()
            x = step(h,1,'r',code=500)
            self.assertEqual(x,Witness())
            self.assertEqual(step(h,1+gap,'s').alternatives(),(True,False,True,gap>LIMIT))
            self.assertEqual(x,Witness())

    def test_rotation_and_unrelated_owners(self):
        h = ReadHistory()
        x = step(h,0,'r','POST',None,after='u')
        self.assertFalse(any(x.alternatives()))
        self.assertEqual(step(h,1,'s',owner='v'),Witness())
        self.assertEqual(step(h,2,'d',owner='u').alternatives(),(False,)*4)
        self.assertEqual(h.begin(3,(get('e'),),complete=True),(None,))
        self.assertFalse(h.valid)

    def test_gap_resets_only_recent(self):
        h = ReadHistory()
        step(h,1,'post','POST')
        step(h,2,'keep',code=200)
        self.assertEqual(step(h,LIMIT+3,'read').alternatives(),(False,False,True,True))

    def test_concurrent_calls_reset_without_erasing_other_task(self):
        h = ReadHistory()
        step(h,1,'past','POST')
        step(h,2,'old','POST',owner='u')
        self.assertEqual(h.begin(3,(get('a'),get('b')),complete=True),(Witness(),)*2)
        self.assertTrue(h.close((Link('b','t'),Link('a','t')),{'b':501},verified=True))
        self.assertEqual(step(h,4,'c'),Witness())
        self.assertTrue(step(h,5,'d',owner='u').post)

    def test_simultaneous_rotation_chain(self):
        h = ReadHistory()
        step(h,0,'past','POST')
        h.begin(1,(get('r'),get('s','n')),complete=True)
        self.assertTrue(h.close((Link('s','m'),Link('r','n')),{},verified=True))
        self.assertEqual(step(h,2,'x',owner='m'),Witness())

    def test_hidden_object_and_unverified_close(self):
        h = ReadHistory()
        step(h,0,'earlier',code=404)
        item = Hint('s','t','GET',2)
        self.assertTrue(h.begin(1,(item,),complete=True)[0].failed)
        self.assertFalse(h.close((Link('s','t'),),{},verified=False))
        self.assertEqual(h.begin(2,(get('e'),),complete=True),(None,))

    def test_incomplete_group_is_never_accepted(self):
        h = ReadHistory()
        self.assertEqual(h.begin(1,(get('a'),get('b')),complete=False),(None,None))
        self.assertFalse(h.valid)
