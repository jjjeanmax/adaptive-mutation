"""Regression checks for the fixed two-attempt passive contract."""
import unittest
from phase_request_fixed_session import FixedSession, EMPTY, GAP


class Model:
    def infer(self, history, method, service, kind):
        return 2,2


def owner(i):
    return dict(task=f't{i}',version=1,attempt=f'a{i}')


def new():
    seats = [dict(op='seat',session='s',at=1,issued=0,until=10**11,
                  slot=f'w{k}',generation=1,**owner(k)) for k in range(2)]
    return FixedSession(seats, Model(), (object(),object()), 2)


def events(state,k=0,at=20,alias=None):
    token = f'tok{at}'
    first = dict(session='s',token=token,method='GET',service=1,until=at+GAP)
    call = dict(token=token,method='GET',service=1,before=alias or f'x{k}',kind=2)
    group = [dict(op='bind',at=at-6,issued=at-7,**first,**owner(k)),
             dict(op='accept',at=at-3,issued=at-4,**first,**owner(k)),
             dict(op='work',session='s',at=at-1,issued=at-2,until=at+GAP,
                  slot=f'w{k}',generation=1,**call),
             dict(op='issue',session='s',at=at,calls=[dict(call,available=at-1)],
                  receipts=[],change=None)]
    frame = state.frames[k]
    result = dict(token=token,before=call['before'],after=call['before'],
                  status=200,witness=None,joined=False,**owner(k))
    close = dict(op='close',session='s',at=at+4,results=[result])
    return group,[(frame,frame.operand,at-1)],close


class Fixed(unittest.TestCase):
    def setUp(self):
        self.s = new()

    def prime(self,k=0,at=20):
        e,x,c = events(self.s,k,at)
        a, = self.s.issue(e,x)
        self.assertEqual((a.index,a.main),(k,63))
        self.assertTrue(self.s.close(c))

    def test_consumption(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        a, = self.s.issue(e,x)
        self.assertEqual((a.main,a.index),(2,0))
        f = self.s.frames[0]
        self.assertFalse(self.s.usable('tok40',f,f.operand,40))
        self.assertFalse(self.s.usable('tok40',f,object(),41))
        self.assertTrue(self.s.usable('tok40',f,f.operand,42))
        self.assertTrue(self.s.close(c))
        self.assertFalse(self.s.usable('tok40',f,f.operand,45))

    def test_alias_swapped_without_sample(self):
        self.prime()
        self.prime(1,40)
        e,_,c = events(self.s,at=60)
        self.assertEqual(self.s.issue(e,[None]),(EMPTY,))
        c['results'][0].update(before='x1',after='x1',**owner(1))
        self.assertFalse(self.s.close(c))
        self.assertEqual(self.s.histories[1].last,40)
        self.assertEqual(self.s.issue(e,[None]),(EMPTY,))

    def test_new_owner_must_match_close(self):
        e,_,c = events(self.s)
        self.s.issue(e,[None])
        c['results'][0].update(**owner(1))
        self.assertFalse(self.s.close(c))

    def test_old_local_observation(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        f,operand,_ = x[0]
        self.assertEqual(self.s.issue(e,[(f,operand,22)]),(EMPTY,))
        self.assertTrue(self.s.close(c))

    def test_old_issuance_with_new_receipt(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        e[0]['issued'],e[1]['issued'],e[2]['issued'] = 19,20,21
        self.assertEqual(self.s.issue(e,x),(EMPTY,))
        self.assertTrue(self.s.failed)

    def test_absent_intake_still_observed(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        del e[1]
        a, = self.s.issue(e,x)
        self.assertEqual((a.main,a.index),(2,0))
        self.assertTrue(self.s.close(c))

    def test_sender_does_not_override_observation(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        e[0].update(**owner(1))
        self.assertEqual(self.s.issue(e,x),(EMPTY,))
        self.assertTrue(self.s.close(c))

    def test_cutoff(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        e[0]['until'] = 40
        self.assertEqual(self.s.issue(e,x),(EMPTY,))
        self.assertTrue(self.s.close(c))

    def test_after_pause(self):
        self.prime()
        e,x,c = events(self.s,at=GAP+50)
        self.assertEqual(self.s.issue(e,x)[0].main,63)
        self.assertTrue(self.s.close(c))

    def test_retired_frame(self):
        self.prime()
        e,x,_ = events(self.s,at=40)
        self.assertEqual(self.s.issue(e,x)[0].main,2)
        f = self.s.frames[0]
        self.s.registry.retire(f,41)
        self.assertFalse(self.s.usable('tok40',f,f.operand,42))

    def test_wrong_slot_generation(self):
        self.prime()
        e,x,c = events(self.s,at=40)
        e[2]['generation'] = 2
        self.assertEqual(self.s.issue(e,x),(EMPTY,))
        self.assertTrue(self.s.close(c))

    def test_new_alias_not_old_history(self):
        self.prime()
        e,x,c = events(self.s,at=40,alias='unknown')
        self.assertEqual(self.s.issue(e,x)[0].main,63)
        self.assertFalse(self.s.close(c))

    def test_duplicate_deadline(self):
        e,x,c = events(self.s)
        e.insert(0,e[0])
        self.assertEqual(self.s.issue(e,x),(EMPTY,))
        self.assertFalse(self.s.close(c))


if __name__=='__main__':
    unittest.main()
